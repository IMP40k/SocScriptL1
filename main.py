from OpenSSL import SSL
from urllib.parse import urlparse
import ssl
import socket
import ipaddress
import pandas as pd
from analys_vt import analysVT
from det_rel_vt import det_VT
from hash_vt import hashVt
from hash_kt import hashKt
from ip_kt import ipkt
from domainorurl_kt import domainorurlkt
from anyrun_module import AnyRun


pd.set_option('display.max_rows', None)
API_key_vt = 'f5022e7e50683a6869b5da5a4d1a94a6f440996c5955441954f6ed08fdba954e' # API VirusTotal
API_key_kt = 'FSvcSmidS2SoQaX070oWvg=='                                         # API Kaspersky threat
anyrun = AnyRun('jkPKkY8EnWGpu8csgAFoeJpKEeWNyn7dZY5EzTjk')

target = input ("Url,IP,domain or file hash: ")

vt_analys = analysVT(API_key_vt)
dev_ap = det_VT(API_key_vt)
hash_vt = hashVt(API_key_vt)

hash_kt = hashKt(API_key_kt)
ip_kt = ipkt(API_key_kt)

domainorurl_kt = domainorurlkt(API_key_kt)

def get_ssl_cert(hostname, port=443):
    try:
        context = ssl.create_default_context()

        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

                return {
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "serial": cert.get("serialNumber"),
                }

    except Exception as e:
        return {"error": str(e)}
def parse_issuer(issuer):
    try:
        return ", ".join(
            f"{item[0][0]}={item[0][1]}" for item in issuer
        )
    except:
        return str(issuer)

def print_ssl_report(hostname):
    cert = get_ssl_cert(hostname)

    print("\n[SSL/TLS REPORT]")
    if "error" in cert:
        print("SSL error:", cert["error"])
        return

    print("Subject:", cert["subject"])
    print("Issuer (CA):", parse_issuer(cert["issuer"]))
    print("Valid from:", cert["not_before"])
    print("Valid until:", cert["not_after"])
    print("Serial:", cert["serial"])

def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


if len(target) in (32, 40, 64):
    # HASH
    hash_data = hash_vt.hashchk(target)
    hash_vt.reporthash(hash_data)
    hash_vt.statusmal(hash_data)

    hash_dataKt = hash_kt.hashchkkt(target)
    hash_kt.reporthashkt(hash_dataKt)

elif is_ip(target):
    # IP
    ip_dataKt = ip_kt.chek_ip_kt(target)

    data = vt_analys.check_url(target)
    vt_analys.pad(data)
    vt_analys.status_mal(data)
    dev_ap.detchek_url(data)

    if ip_dataKt:
        ip_kt.reportipkt(ip_dataKt)

else:

    data = vt_analys.check_url(target)
    vt_analys.pad(data)
    vt_analys.status_mal(data)
    dev_ap.detchek_url(data)

    if target.startswith(("http://", "https://")):

        hostname = urlparse(target).hostname
        if hostname:
            print_ssl_report(hostname)

        try:
            url_data = domainorurl_kt.urlkt(target)
            if url_data:
                domainorurl_kt.report_url(url_data)
        except Exception as e:
            print("Kaspersky URL error:", e)

        try:
            ar_data = anyrun.check_url(target)
            if ar_data:
                anyrun.report(ar_data)
        except Exception as e:
            print("ANY.RUN error:", e)

    else:

        hostname = target
        print_ssl_report(hostname)
        try:
            domain_data = domainorurl_kt.domaiankt(target)
            if domain_data:
                domainorurl_kt.report_domain(domain_data)
        except Exception as e:
            print("Kaspersky Domain error:", e)







