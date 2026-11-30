#!/usr/bin/env python3
import argparse
import ipaddress
import logging
import os
import random
import socket
import sys
import time
from scapy.all import sr1, conf
from scapy.layers.inet import IP, ICMP, TCP, UDP
from scapy.layers.inet6 import (IPv6, ICMPv6EchoRequest, ICMPv6EchoReply,
                                ICMPv6TimeExceeded, ICMPv6DestUnreach)
from scapy.layers.dns import DNS, DNSQR

from whois import get_asn

logging.getLogger("scapy.runtime").setLevel(logging.ERROR) # убираем вывод scapy в консоль
logging.getLogger("scapy.loading").setLevel(logging.ERROR)
conf.verb = 0



def build_packet(dst, ttl, proto, port, v6):
    net = IPv6(dst=dst, hlim=ttl) if v6 else IP(dst=dst, ttl=ttl)

    if proto == "icmp":
        identifier = os.getpid() & 0xFFFF # идентификатор - первые 16 бит pid процесса
        layer4 = ICMPv6EchoRequest(id=identifier, seq=ttl) if v6 else ICMP(id=identifier, seq=ttl) # создаем заголовок
    elif proto == "tcp":
        layer4 = TCP(sport=random.randint(1024, 65535), dport=port, flags="S") # syn
    else:  # udp
        if port == 53:
            payload = DNS(rd=1, qd=DNSQR(qname="example.com"))
        else:
            payload = b"\x00" * 16 # полезная нагрузка
        layer4 = UDP(sport=random.randint(1024, 65535), dport=port) / payload
    return net / layer4 # транспортный уровень вкладывает внутрь сетевого



def classify(resp, proto, target_ip):
    """ hop - промежуточный роутер,
        done - цель достигнута,
        None - игнорируем
    """

    if resp.haslayer(ICMP): # ICMPv4
        t, c = resp[ICMP].type, resp[ICMP].code
        if t == 11: # time Exceeded - закончился ttl
            return "hop"
        if t == 0: # Echo Reply - сервер ответил на ICMP
            return "done"
        if t == 3 and c == 3 and proto == "udp":  # Port Unreachable - порт не слушают
            return "done"
        return None

    if resp.haslayer(ICMPv6TimeExceeded): # ICMPv6
        return "hop"
    if resp.haslayer(ICMPv6EchoReply):
        return "done"
    if resp.haslayer(ICMPv6DestUnreach) and resp[ICMPv6DestUnreach].code == 4 and proto == "udp":
        return "done"

    if resp.haslayer(TCP): #tcp
        flags = int(resp[TCP].flags)
        if (flags & 0x04) or ((flags & 0x12) == 0x12): # rst(порт закрыт) или syn+ack(порт открыт)
            return "done"


    if proto == "udp" and resp.haslayer(UDP):
        if ipaddress.ip_address(resp.src) == ipaddress.ip_address(target_ip):
            return "done"

    return None


def resolve(host): # домен/ip => ip
    return socket.getaddrinfo(host, None)[0][4][0]

def ipv6_route_ok(dst):
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect((dst, 33434))
        return True
    except OSError:
        return False



def trace(args):

    try:
        dst = resolve(args.ip)
    except socket.gaierror:
        print(f"некорректный ip/домен {args.ip}")
        sys.exit(1)

    v6 = (ipaddress.ip_address(dst).version == 6)
    if v6 and not ipv6_route_ok(dst):
        print(f"Нет IPv6-маршрута до {dst} (проверьте: ip -6 route)", file=sys.stderr)
        sys.exit(1)
    port = args.port or (80 if args.proto == "tcp" else 33434)

    for ttl in range(1, args.max_hops + 1):
        packet = build_packet(dst, ttl, args.proto, port, v6)

        t0 = time.perf_counter()
        try:
            resp = sr1(packet, timeout=args.timeout, verbose=0) # отправляем и получаем пакет
        except OSError:
            resp = None
        rtt_ms = (time.perf_counter() - t0) * 1000

        if resp is None: # ответ не пришел за timeout
            print(f"{ttl} *")
            continue

        line = f"{ttl} {resp.src}"
        if args.as_info: # если флаг -v
            line += f" [{get_asn(resp.src)}]"
        line += f" [{rtt_ms:.2f},ms]"
        print(line)

        if classify(resp, args.proto, dst) == "done":
            break


def parse_args():
    p = argparse.ArgumentParser(description="Traceroute по ICMP/TCP/UDP")
    p.add_argument("-t", dest="timeout", type=float, default=2.0,
                   help="таймаут ожидания ответа, с (по умолчанию 2)")
    p.add_argument("-p", dest="port", type=int,
                   help="порт для tcp/udp")
    p.add_argument("-n", dest="max_hops", type=int, default=30,
                   help="максимальное число запросов (ttl)")
    p.add_argument("-v", dest="as_info", action="store_true",
                   help="вывод номера автономной системы")
    p.add_argument("ip", help="IP-адрес (IPv4 или IPv6)")
    p.add_argument("proto", choices=["tcp", "udp", "icmp"],
                   help="протокол: tcp, udp или icmp")
    return p.parse_args()


if __name__ == "__main__":
    trace(parse_args())