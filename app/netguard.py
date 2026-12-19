"""Protecao contra SSRF: o URL do webhook vem do cliente e nao pode apontar para a rede interna."""
import ipaddress
import socket
from urllib.parse import urlparse


def _blocked(ip: ipaddress._BaseAddress) -> bool:
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
            or getattr(ip, "is_site_local", False))


def check_webhook_url(url: str) -> None:
    """Levanta ValueError se o URL nao for https ou resolver para um endereco nao publico.
    Limite conhecido: entre esta verificacao e o envio o DNS pode mudar (rebinding); em producao complete
    com uma regra de rede (egress) que proiba o acesso a redes privadas e ao endereco de metadados da cloud."""
    u = urlparse(url)
    if u.scheme != "https":
        raise ValueError("O webhook tem de usar https.")
    if not u.hostname or u.username or u.password:
        raise ValueError("URL de webhook inválido.")
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValueError("Não foi possível resolver o endereço do webhook.")
    for info in infos:
        if _blocked(ipaddress.ip_address(info[4][0].split("%")[0])):
            raise ValueError("O webhook não pode apontar para endereços privados ou internos.")
