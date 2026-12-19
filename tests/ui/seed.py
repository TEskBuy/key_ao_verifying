import httpx
B="http://localhost:8765"; A={"X-Admin-Key":"admin-key-for-tests"}; PW="correct-horse-battery"
PNG=b"\x89PNG\r\n\x1a\n"+b"0"*200
c=httpx.Client(base_url=B)
t=c.post("/admin/tenants",headers=A,json={"name":"VPay","environment":"sandbox"}).json()
for role,n in (("operator","Olga Operadora"),("supervisor","Sérgio Supervisor"),("admin","Ana Admin"),("auditor","Augusto Auditor")):
    assert c.post("/admin/staff",headers=A,json={"email":f"{role}@vpaykyc.ao","name":n,"role":role,"password":PW}).status_code==201
h={"Authorization":"Bearer "+t["api_key"]}
for ref in ("utilizador-001","utilizador-002","<img src=x onerror=window.__xss=1><script>window.__xss=2</script>"):
    vid=c.post("/v1/verifications",headers=h,json={"external_ref":ref,"consent_biometric":True}).json()["id"]
    for side in("front","back"): c.post(f"/v1/verifications/{vid}/documents",headers=h,data={"side":side},files={"file":("a.png",PNG,"image/png")})
    c.post(f"/v1/verifications/{vid}/face",headers=h,files={"selfie":("s.png",PNG,"image/png")})
    c.post(f"/v1/verifications/{vid}/submit",headers=h)
import time; time.sleep(1.5); print(c.get("/v1/verifications",headers=h).json()[0]["state"])
