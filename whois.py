import ipaddress
import socket
import re


WHOIS_PORT = 43

def whois_query(server, query):
    with socket.create_connection((server, WHOIS_PORT), timeout=5) as s:
        s.sendall(query.encode("ascii") + b"\r\n")
        data = bytearray()
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    return data.decode("utf-8", errors="replace")


_asn_cache = {} # { ip : номер AS }


def find_rir(ip): # находим организацию rir которой принадлежит данный ip
    text = whois_query("whois.iana.org", ip)
    m = re.search(r"^refer:\s*(\S+)", text, re.M | re.I)
    return m.group(1).lower() if m else None


def extract_as(text): # ищем номер as
    matches = re.findall(r"^(?:origin|OriginAS|aut-num):[ \t]*(AS\d+|\d+)", text, re.M | re.I)
    if not matches:
        return None
    val = matches[-1].upper()
    if not val.startswith("AS"):
        val = f"AS{val}"
    return val

def cymru_asn(ip): # запасной вариант вычленения as
    text = whois_query("whois.cymru.com", f"-v {ip}")
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if parts and parts[0].isdigit():
            return f"AS{parts[0]}"
    return None

def get_asn(ip):
    if ip in _asn_cache:
        return _asn_cache[ip]
    try:
        if ipaddress.ip_address(ip).is_private:
            return "private"
    except ValueError:
        return "?"

    asn = None
    try:
        rir = find_rir(ip)
        if not rir:
            asn = "?"
        # запрос с учетом синтаксиса конкретного rir
        elif "arin" in rir:
            asn = extract_as(whois_query("whois.arin.net", f"n + {ip}"))
        elif "apnic" in rir:
            asn = extract_as(whois_query("whois.apnic.net", f"-V Md5.5.7 {ip}"))
        elif "ripe" in rir:
            asn = extract_as(whois_query("whois.ripe.net", f"-T route,route6 -L {ip}"))
            if not asn:
                asn = extract_as(whois_query("whois.ripe.net", ip))
        elif "lacnic" in rir:
            asn = extract_as(whois_query("whois.lacnic.net", ip))
        elif "afrinic" in rir:
            asn = extract_as(whois_query("whois.afrinic.net", ip))
        else:
            asn = extract_as(whois_query(rir, ip))
    except (OSError, socket.timeout):
        pass

    asn = asn or cymru_asn(ip)
    _asn_cache[ip] = asn
    return asn