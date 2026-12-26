#!/usr/bin/env python3
"""Offline SIP dialog simulator: ACK CSeq/branch/Route/To-tag rules.

Models the UAS that sent BYE Reason SIP;cause=408 "no ACK received":
it accepts an ACK to its 200 only if CSeq number == INVITE CSeq.
No network, no call to Owner.
"""
import pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from sip_dialog import (build_request, build_dialog_response,
                        parse_cseq, parse_record_route_entries,
                        route_headers_from, Ack2xxCache)

KW = dict(user="assistant", domain="sip.example.com",
          callee="owner", local_ip="203.0.113.11", from_tag="ftag123",
          call_id="abc@sip.example.com")
fails = []
def check(name, cond):
    print(("OK  " if cond else "FAIL"), name)
    if not cond: fails.append(name)

def hdr(msg, name):
    m = re.search(rf"(?im)^{re.escape(name)}:\s*(.+)$", msg)
    return m.group(1).strip() if m else None

# Sequence as in sip_call.py: REGISTER 1, REGISTER auth 2, INVITE 3,
# 407 -> ACK (cseq 3, same branch), INVITE auth 4, 200 -> ACK (cseq 4,
# new branch), BYE 5.
invite1 = build_request("INVITE", "sip:owner@sip.example.com",
                        cseq=3, branch="z9hG4bKinv1", **KW)
ack407 = build_request("ACK", "sip:owner@sip.example.com",
                       cseq=3, branch="z9hG4bKinv1", to_tag="ptag", **KW)
invite2 = build_request("INVITE", "sip:owner@sip.example.com",
                        cseq=4, branch="z9hG4bKinv2", **KW)
resp200 = ("SIP/2.0 200 OK\r\n"
           "Record-Route: <sip:proxy1.example;lr>, <sip:proxy2.example;lr>\r\n"
           "Record-Route: <sip:proxy3.example;lr>\r\n"
           "Contact: <sip:owner@203.0.113.10:5061;transport=tls>\r\n"
           "To: <sip:owner@sip.example.com>;tag=utag999\r\n"
           "CSeq: 4 INVITE\r\nContent-Length: 0\r\n\r\n")
routes = parse_record_route_entries(resp200)
check("record-route entries split", routes == ["<sip:proxy1.example;lr>",
      "<sip:proxy2.example;lr>", "<sip:proxy3.example;lr>"])
route_h = route_headers_from(routes)
check("route set reversed", route_h.splitlines() == [
      "Route: <sip:proxy3.example;lr>", "Route: <sip:proxy2.example;lr>",
      "Route: <sip:proxy1.example;lr>"])
ack200 = build_request("ACK", "sip:owner@203.0.113.10:5061;transport=tls",
                       cseq=4, branch="z9hG4bKack9", extra_headers=route_h,
                       to_tag="utag999", **KW)
bye = build_request("BYE", "sip:owner@203.0.113.10:5061;transport=tls",
                    cseq=5, branch="z9hG4bKbye9", extra_headers=route_h,
                    to_tag="utag999", **KW)

check("ACK407 cseq==INVITE", parse_cseq(ack407) == (3, "ACK"))
check("ACK407 branch==INVITE", "branch=z9hG4bKinv1" in ack407)
check("ACK407 to tag", hdr(ack407, "To").endswith("tag=ptag"))
check("re-INVITE auth cseq incremented, no to tag",
      parse_cseq(invite2) == (4, "INVITE") and "tag=" not in hdr(invite2, "To").split(">", 1)[1])
check("ACK200 cseq==INVITE auth (bug was 5)", parse_cseq(ack200) == (4, "ACK"))
check("ACK200 new branch", "branch=z9hG4bKack9" in ack200
      and "z9hG4bKinv2" not in ack200)
check("ACK200 R-URI=remote Contact",
      ack200.startswith("ACK sip:owner@203.0.113.10:5061;transport=tls SIP/2.0"))
check("ACK200 routes present", ack200.count("\r\nRoute:") == 3)
check("ACK200 to tag from 200", hdr(ack200, "To").endswith("tag=utag999"))
check("ACK200 from tag/call-id dialog", "tag=ftag123" in hdr(ack200, "From")
      and hdr(ack200, "Call-ID") == KW["call_id"])
check("BYE cseq=INVITE+1", parse_cseq(bye) == (5, "BYE"))

# Delta Claude: ACK 2xx porta la stessa Proxy-Authorization dell'INVITE
# autenticato; 200 ritrasmesso rimanda byte identici dalla cache.
invite_auth = ('Proxy-Authorization: Digest username="assistant", '
               'realm="sip.example.com", nonce="n1", '
               'uri="sip:owner@sip.example.com", response="r1"')
ack_auth = build_request("ACK", "sip:owner@203.0.113.10:5061;transport=tls",
                         cseq=4, branch="z9hG4bKackA", extra_headers=route_h,
                         auth=invite_auth, to_tag="utag999", **KW)
check("ACK200 proxy-authorization INVITE copiata",
      hdr(ack_auth, "Proxy-Authorization") == invite_auth.split(": ", 1)[1])
cache = Ack2xxCache()
builds = []
def _build():
    builds.append(1); return ack_auth
a1, resent1 = cache.get_or_build(("cid", "utag999", 4), _build)
a2, resent2 = cache.get_or_build(("cid", "utag999", 4), _build)
check("ack cache primo invio non resent", not resent1 and a1 == ack_auth)
check("ack cache 200 ripetuto byte identici", resent2 and a2 == a1
      and len(builds) == 1)
a3, resent3 = cache.get_or_build(("cid", "utag999", 5), _build)
check("ack cache chiave diversa ricostruisce", not resent3 and len(builds) == 2)
cache.clear()
check("ack cache svuotata al BYE", len(cache) == 0)
a4, resent4 = cache.get_or_build(("cid", "utag999", 5), _build)
check("ack cache dopo clear ricostruisce", not resent4 and len(builds) == 3)

# Fake UAS: 200 retransmitted until ACK with matching CSeq arrives.
class FakeUAS:
    def __init__(self, invite_cseq): self.invite_cseq = invite_cseq; self.acked = False
    def on_ack(self, msg):
        n, m = parse_cseq(msg)
        if m == "ACK" and n == self.invite_cseq: self.acked = True
        return self.acked
uas = FakeUAS(4)
check("UAS rejects old buggy ACK cseq=5",
      not uas.on_ack(build_request("ACK", "sip:x@y", cseq=5, branch="z9hG4bKold", **KW)))
check("UAS accepts fixed ACK cseq=4", uas.on_ack(ack200))

# In-dialog re-INVITE/UPDATE from peer -> our 200 (peer ACKs re-INVITE;
# UPDATE needs no ACK). Record-Route echoed, To tag present.
reinvite = ("INVITE sip:assistant@203.0.113.11:5061;transport=tls SIP/2.0\r\n"
            "Via: SIP/2.0/TLS 203.0.113.10:5061;branch=z9hG4bKre1;rport\r\n"
            "Record-Route: <sip:proxy3.example;lr>\r\n"
            "From: <sip:owner@sip.example.com>;tag=utag999\r\n"
            "To: <sip:assistant@sip.example.com>;tag=ftag123\r\n"
            "Call-ID: abc@sip.example.com\r\nCSeq: 111 INVITE\r\n"
            "Content-Type: application/sdp\r\nContent-Length: 4\r\n\r\nv=0\r\n")
r200 = build_dialog_response(reinvite, local_tag="ftag123",
                             contact_uri="sip:assistant@203.0.113.11:5061;transport=tls",
                             body="v=0\r\n")
check("re-INVITE 200 cseq echo", parse_cseq(r200) == (111, "INVITE"))
check("re-INVITE 200 record-route echo", "Record-Route: <sip:proxy3.example;lr>" in r200)
check("re-INVITE 200 to tag", "tag=ftag123" in hdr(r200, "To"))
check("re-INVITE 200 contact+sdp", "Contact: <sip:assistant@" in r200
      and "Content-Type: application/sdp" in r200)
update = reinvite.replace("INVITE sip:", "UPDATE sip:").replace("CSeq: 111 INVITE", "CSeq: 112 UPDATE")
u200 = build_dialog_response(update, local_tag="ftag123",
                             contact_uri="sip:assistant@203.0.113.11:5061;transport=tls")
check("UPDATE 200 no body needed", parse_cseq(u200) == (112, "UPDATE")
      and u200.endswith("Content-Length: 0\r\n\r\n"))

# Wiring in sip_call.py (the actual call path)
src = (pathlib.Path(__file__).parent / "sip_call.py").read_text()
check("sip_call ACK200 cseq_override=invite_cseq",
      "cseq_override=invite_cseq, to_tag=to_tag" in src)
check("sip_call ACK407 same branch+cseq",
      "cseq_override=invite_cseq,\n                         branch_override=branch" in src)
check("sip_call retransmitted 200 re-ACK", "200 ritrasmesso" in src)
check("sip_call challenged ACK/BYE handled", "ACK sfidato" in src and "BYE sfidato" in src)
check("sip_call ACK sanitized log", 'sip_log("out", ack)' in src
      and "ACK 200 inviato" in src)
check("sip_call no ACK cseq increment path",
      'request("ACK", remote_target, route_headers)' not in src)
check("sip_call invite_auth salvata e in ACK200",
      "invite_auth = auth_header(kind, p, \"INVITE\", invite_uri)" in src
      and "auth=invite_auth" in src)
check("sip_call ack cache identico + clear BYE",
      "Ack2xxCache" in src and "ack_cache.get_or_build" in src
      and src.count("ack_cache.clear()") >= 2)
check("sip_call ack_sent/ack_resent log", "ack_resent" in src
      and "ack_sent" in src)
# ACK prima di ICE/greeting: send_ack_2xx(primo 200) precede turn.connect
check("sip_call ACK immediato prima ICE",
      src.index('send_ack_2xx("primo 200")') < src.index("turn.connect("))
check("sip_call stessa TLS send lock", "_send_lock" in src
      and "sock.sendall" in src)

print(f"\n{len(fails)} fail" if fails else "\nALL OK")
sys.exit(1 if fails else 0)
