import ipaddress
import logging
import socket
from urllib.parse import urlparse

from langchain.tools import tool

from deerflow.community.jina_ai.jina_client import JinaClient
from deerflow.config import get_app_config
from deerflow.utils.readability import ReadabilityExtractor

logger = logging.getLogger(__name__)
readability_extractor = ReadabilityExtractor()

# Blocked hostnames / IP ranges to prevent SSRF attacks against internal services.
_SSRF_BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "metadata.google.internal",       # GCP metadata
    "metadata.aws.internal",
    "169.254.169.254",                 # AWS/GCP/Azure instance metadata
    "fd00::1",
})


def _validate_url_for_ssrf(url: str) -> None:
    """Reject URLs that target internal/private networks or cloud metadata endpoints.

    Raises ValueError on blocked URLs.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Only http/https URLs are allowed, got: {parsed.scheme}")

    hostname = parsed.hostname
    if hostname is None:
        raise ValueError("URL must contain a valid hostname")

    # Check explicit blocklist
    if hostname.lower() in _SSRF_BLOCKED_HOSTNAMES:
        raise ValueError(f"Access to {hostname} is blocked (SSRF protection)")

    # Resolve DNS and check if the IP is private/reserved
    try:
        for info in socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise ValueError(
                    f"URL resolves to a private/internal IP ({ip}). "
                    "Access to internal networks is blocked (SSRF protection)."
                )
    except socket.gaierror:
        # DNS resolution failure — let the downstream client handle it
        pass


@tool("web_fetch", parse_docstring=True)
def web_fetch_tool(url: str) -> str:
    """Fetch the contents of a web page at a given URL.
    Only fetch EXACT URLs that have been provided directly by the user or have been returned in results from the web_search and web_fetch tools.
    This tool can NOT access content that requires authentication, such as private Google Docs or pages behind login walls.
    Do NOT add www. to URLs that do NOT have them.
    URLs must include the schema: https://example.com is a valid URL while example.com is an invalid URL.

    Args:
        url: The URL to fetch the contents of.
    """
    try:
        _validate_url_for_ssrf(url)
    except ValueError as e:
        logger.warning("SSRF protection blocked URL %s: %s", url[:200], e)
        return f"Error: {e}"

    jina_client = JinaClient()
    timeout = 10
    config = get_app_config().get_tool_config("web_fetch")
    if config is not None and "timeout" in config.model_extra:
        timeout = config.model_extra.get("timeout")
    html_content = jina_client.crawl(url, return_format="html", timeout=timeout)
    article = readability_extractor.extract_article(html_content)
    return article.to_markdown()[:4096]
