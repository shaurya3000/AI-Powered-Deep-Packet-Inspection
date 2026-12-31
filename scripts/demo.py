"""Synthetic requests only. No sockets or network access."""
from generate_sample import packet, tls, write_capture, ROOT
def demo():
    client, server = '192.0.2.1', '203.0.113.10'
    return [
        packet(client,server,3000,8080,b'GET / HTTP/1.1\r\nhOsT: GitHub.COM:8080\r\n\r\n'),
        packet(client,server,3001,443,tls('www.youtube.com')),
        packet(server,client,8080,3000,b'HTTP/1.1 204 No Content\r\n\r\n'),
        packet(server,client,443,3001,b'example'),
        packet(client,server,3002,443,tls('facebook.com')),
        packet(client,server,3003,443,tls('notyoutube.com')),
    ]
if __name__=='__main__':
    write_capture(ROOT/'captures'/'applications.pcap',demo())
