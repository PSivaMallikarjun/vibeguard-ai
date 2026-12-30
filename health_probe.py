"""Explicit local HTTP probe: checks status and latency; no redirects or credentials."""
import argparse,http.client,ipaddress,json,time
from urllib.parse import urlsplit

def probe(url,timeout=5):
    target=urlsplit(url)
    if target.scheme!="http" or not target.hostname or target.username or target.password or target.fragment:
        raise ValueError("Use a literal http loopback URL")
    host=ipaddress.ip_address(target.hostname)
    if not host.is_loopback: raise ValueError("Only loopback probes are supported")
    start=time.monotonic()
    conn=http.client.HTTPConnection(str(host),target.port or 80,timeout=timeout)
    try:
        conn.request("GET",(target.path or "/")+("?" + target.query if target.query else ""))
        r=conn.getresponse()
        return {"status":r.status,"latency_ms":round((time.monotonic()-start)*1000,2),"healthy":200<=r.status<300}
    finally: conn.close()
if __name__=="__main__":
    p=argparse.ArgumentParser(); p.add_argument("url"); p.add_argument("--timeout",type=float,default=5); a=p.parse_args()
    try:
        result=probe(a.url,a.timeout); print(json.dumps(result)); raise SystemExit(0 if result["healthy"] else 2)
    except (ValueError,OSError) as e:
        print(json.dumps({"healthy":False,"error":type(e).__name__})); raise SystemExit(2)
