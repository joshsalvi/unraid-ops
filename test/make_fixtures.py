"""Synthetic reports matching unraid-ops' schemas (field names from unraid_ops.py)."""
import json, random, sqlite3, time, datetime as dt, sys
from pathlib import Path
random.seed(7)
R = Path(sys.argv[1]); S = Path(sys.argv[2])
L = R/"latest"; L.mkdir(parents=True, exist_ok=True); S.mkdir(parents=True, exist_ok=True)
TiB = 2**40; GiB = 2**30
now = dt.datetime.now()
findings = [
 {"sev":"warn","area":"smart","msg":"parity2 ST18000NM000J DEMO0002: UDMA_CRC_Error_Count=97.","fix":"CRC errors = cabling/backplane; reseat or replace SATA cable.","new":False,"first_seen":"2026-10-23T09:12"},
 {"sev":"warn","area":"smart","msg":"disk7 ST18000NM003D DEMO0012: UDMA_CRC_Error_Count=27.","fix":"CRC errors = cabling/backplane; reseat or replace SATA cable.","new":False,"first_seen":"2026-10-23T09:12"},
 {"sev":"warn","area":"updates","msg":"7 containers have newer images: plex, sonarr, radarr, homepage, sabnzbd, tautulli, overseerr.","fix":"Docker tab → Check for updates, or compose-update for stacks.","new":True,"first_seen":now.isoformat(timespec="minutes")},
 {"sev":"warn","area":"container-logs","msg":"deluge: 412 error lines in 24h.","fix":"Top: Password does not match","new":False,"first_seen":"2026-11-02T06:05"},
 {"sev":"warn","area":"space","msg":"Pool 'cache_primary' projected full in 11.4 days at current growth.","fix":"","new":True,"first_seen":now.isoformat(timespec="minutes")},
 {"sev":"info","area":"parity","msg":"Last parity check 21 days ago.","fix":"","new":False,"first_seen":"2026-11-25T03:00"},
 {"sev":"info","area":"docker","msg":"calibre-web: Exited (137) 7 weeks ago.","fix":"","new":False,"first_seen":"2026-10-25T08:00"},
 {"sev":"info","area":"mover","msg":"appdata has 3 files on the array.","fix":"Set appdata to cache-only and run mover once.","new":False,"first_seen":"2026-10-26T06:05"},
]
cnt = {}
for f in findings: cnt[f["sev"]] = cnt.get(f["sev"],0)+1
summary = {"generated": now.isoformat(timespec="seconds"), "level":"warn", "ran":["health","mover","updates","logs"], "duration_s": 48.3, "counts": cnt, "unraid_version":"7.3.4"}
disks=[]
arr=[("parity","sdm","ST18000NM000J_DEMO0001"),("parity2","sdj","ST18000NM000J_DEMO0002")]+[(f"disk{i}",d,m) for i,(d,m) in enumerate([("sdf","WDC_WD101EFBX_DEMO0003"),("sdl","ST16000NM000D_DEMO0004"),("sdc","ST16000NM000J_DEMO0005"),("sdg","ST10000NE0008_DEMO0006"),("sdk","ST16000NM000D_DEMO0007"),("sdh","ST10000VN0008_DEMO0008"),("sdn","ST18000NM003D_DEMO0009"),("sde","WDC_WD101EFBX_DEMO0010"),("sdd","ST16000NM000J_DEMO0011")],1)]
for n,d,i in arr: disks.append({"name":n,"device":d,"id":i,"status":"DISK_OK","temp":str(random.choice([31,33,35,36,38,41,"*"])) ,"errors":0,"color":"green-on","fs":"" if "parity" in n else "xfs","rotational":True})
disks[4]["temp"]="47"
for n,d,i in [("cache_primary","sdi","Samsung_SSD_870_EVO_DEMO0101"),("cache_primary2","nvme0n1","WD_BLACK_SN850X_DEMO0102"),("cache_secondary","nvme1n1","WD_Red_SN700_DEMO0103")]:
    disks.append({"name":n,"device":d,"id":i,"status":"DISK_OK","temp":str(random.choice([38,44,52])),"errors":0,"color":"green-on","fs":"btrfs","rotational":False})
smart=[]
for x in disks:
    r={"dev":x["device"],"model":x["id"].split("_")[0],"serial":x["id"].split("_")[-1],"passed":True,"hours":random.randint(9000,52000)}
    if x["rotational"]: r.update({"Reallocated_Sector_Ct":0,"Current_Pending_Sector":0,"Offline_Uncorrectable":0,"UDMA_CRC_Error_Count":0,"Command_Timeout":0,"last_selftest":"Completed without error"})
    else: r.update({"pct_used":random.choice([3,11,24]),"media_errors":0,"spare":100,"crit_warn":0})
    smart.append(r)
smart[1]["UDMA_CRC_Error_Count"]=97; smart[8]["UDMA_CRC_Error_Count"]=27
space=[{"mount":"cache_primary","kind":"pool","used":int(1.52*TiB),"total":int(1.82*TiB),"pct":83.5,"growth_per_day":int(26*GiB),"days_to_full":11.4},
       {"mount":"cache_secondary","kind":"pool","used":int(0.61*TiB),"total":int(1.82*TiB),"pct":33.5,"growth_per_day":int(1.2*GiB),"days_to_full":1050.0}]
for x in arr[2:]:
    tot = (16 if "16" in x[2] else 18 if "18" in x[2] else 10)*1e12
    pct = random.uniform(62,97); space.append({"mount":x[0],"kind":"array","used":int(tot*pct/100),"total":int(tot),"pct":round(pct,1)})
space += [{"mount":"user","kind":"total","used":int(98*TiB),"total":int(128*TiB),"pct":76.6},
          {"mount":"/var/log","kind":"tmpfs","used":int(41*2**20),"total":int(128*2**20),"pct":32.0},
          {"mount":"/var/lib/docker","kind":"host","used":int(71*GiB),"total":int(100*GiB),"pct":71.0},
          {"mount":"/boot","kind":"host","used":int(1.1*GiB),"total":int(29*GiB),"pct":3.8}]
mover={"shares":[{"share":"appdata","useCache":"only","pool":"cache_primary","secondary":"","floor":"50GB","pending_old_files":0,"pending_old_bytes":0},
 {"share":"data","useCache":"yes","pool":"cache_primary","secondary":"array","floor":"100GB","pending_old_files":1842,"pending_old_bytes":int(212*GiB)},
 {"share":"system","useCache":"only","pool":"cache_primary","secondary":"","floor":"","pending_old_files":0,"pending_old_bytes":0},
 {"share":"backups","useCache":"no","pool":"","secondary":"array","floor":"","pending_old_files":0,"pending_old_bytes":0},
 {"share":"virtual_machines","useCache":"prefer","pool":"cache_secondary","secondary":"array","floor":"","pending_old_files":12,"pending_old_bytes":int(31*GiB)}],
 "pools":["cache_primary","cache_secondary"],"deep":False,"mover_tuning_version":"2026.10.17","mover_running":False,
 "recommendations":["data: 1,842 files older than 3 days still on cache_primary — mover runs nightly 03:40; check 'skip in-use files'.","appdata: 3 files on disk4 — set cache-only and run mover once."]}
names=["plex","sonarr","radarr","lidarr","prowlarr","sabnzbd","deluge","qbittorrent","tautulli","overseerr","homepage","ollama","open-webui","SearXNG","unraid-ops","calibre-web-automated","audiobookshelf","storyteller","chaptarr","homeassistant"]
upd={"plex","sonarr","radarr","homepage","sabnzbd","tautulli","overseerr"}
containers=[{"name":n,"image":f"lscr.io/linuxserver/{n.lower()}:latest","status":"update" if n in upd else "current","managed_by":"compose" if n in ("unraid-ops","calibre-web-automated","chaptarr") else "template","restart_count":3 if n=="deluge" else 0,"health":"unhealthy" if n=="deluge" else ("healthy" if n in ("plex","homeassistant") else "")} for n in names]
logs={"syslog":{"ata_bus":{"count":14,"first":"Dec 12 02:14:51 Tower kernel: ata7.00: exception Emask 0x10 SAct 0x0 SErr 0x400100 action 0x6 frozen","last":"Dec 16 03:41:02 Tower kernel: ata7: hard resetting link","samples":["Dec 15 22:10:44 Tower kernel: ata7.00: exception Emask 0x10 SAct 0x0","Dec 16 03:41:02 Tower kernel: ata7: hard resetting link"]},
  "docker_daemon":{"count":3,"first":"dockerd level=error msg=\"Handler for GET /containers/json returned error\"","last":"dockerd level=error","samples":["dockerd level=error msg=\"Not continuing with pull after error\""]}},
  "containers":sorted([{"name":n,"error_lines":e,"top":[[t,c] for t,c in tops]} for n,e,tops in [("deluge",412,[("Password does not match",380),("Auth failed for user #",32)]),("tautulli",96,[("Plex token Unauthorized",96)]),("sonarr",22,[("Couldn't process tracked download",22)]),("radarr",9,[("Indexer request timed out",9)]),("homeassistant",4,[("Error fetching weather data",4)])]],key=lambda r:-r["error_lines"])}
plugins=[{"plugin":"unassigned.devices","local":"2026.11.30","remote":"2026.12.10","status":"update"},{"plugin":"compose.manager","local":"2026.10.02","remote":"2026.10.02","status":"current"},{"plugin":"ca.mover.tuning","local":"2026.10.17","remote":"2026.10.17","status":"current"},{"plugin":"nvidia-driver","local":"2026.11.20","remote":"2026.11.20","status":"current"},{"plugin":"user.scripts","local":"2025.09.01","remote":"2025.09.01","status":"current"}]
dupes={"groups":38,"reclaimable":"212.4 GiB","deferred_groups_within_retention":11,"retention_days":30,"hardlinked_paths_ignored":2271,"files_considered":184320}
for k,v in dict(summary=summary,findings=findings,disks=disks,smart=smart,space=space,mover=mover,containers=containers,logs=logs,plugins=plugins,dupes=dupes).items():
    (L/f"{k}.json").write_text(json.dumps(v,indent=2))
(L/"report.md").write_text("# Unraid ops report — "+summary["generated"]+"\n**Status: WARN** · Unraid 7.3.4 · ran: health, mover, updates, logs · 48s\n\n| Sev | Area | Finding | Fix | New |\n|---|---|---|---|---|\n"+"\n".join(f"| {f['sev']} | {f['area']} | {f['msg']} | {f['fix']} | {'NEW' if f['new'] else f['first_seen']} |" for f in findings)+"\n\n## Space\n| Mount | Kind | % |\n|---|---|---|\n"+"\n".join(f"| {r['mount']} | {r['kind']} | {r['pct']} |" for r in space)+"\n\n<script>alert('xss')</script>\n")
# history: 60 runs over ~60 h + 30 days of usage
H = R/"history"
for i in range(60):
    t = now - dt.timedelta(hours=60-i)
    d = H/t.strftime("%Y%m%d-%H%M%S"); d.mkdir(parents=True, exist_ok=True)
    w = 3 + (i//15) + (1 if i%7==0 else 0); c = 1 if 20<=i<=24 else 0; inf = 3 + i%2
    fs = [{"sev":"warn","area":random.choice(["smart","space","container-logs","updates"]),"msg":"x","new":i%10==0} for _ in range(w)] + [{"sev":"crit","area":"hardware","msg":"y","new":False}]*c + [{"sev":"info","area":"parity","msg":"z","new":False}]*inf
    (d/"summary.json").write_text(json.dumps({"generated":t.isoformat(timespec="seconds"),"level":"crit" if c else "warn","ran":["health"] if t.hour!=6 else ["health","mover","updates","logs"],"duration_s":round(random.uniform(4,50),1),"counts":{k:v for k,v in {"crit":c,"warn":w,"info":inf}.items() if v}}))
    (d/"findings.json").write_text(json.dumps(fs))
con=sqlite3.connect(S/"unraid_ops.sqlite"); con.execute("CREATE TABLE IF NOT EXISTS usage(ts INTEGER, mount TEXT, used INTEGER, total INTEGER)")
t0=int(time.time())-90*86400
for h in range(0,90*24,3):
    ts=t0+h*3600
    con.execute("INSERT INTO usage VALUES(?,?,?,?)",(ts,"cache_primary",int((0.9+0.62*h/(90*24)+0.05*random.random())*TiB),int(1.82*TiB)))
    con.execute("INSERT INTO usage VALUES(?,?,?,?)",(ts,"cache_secondary",int((0.58+0.03*h/(90*24))*TiB),int(1.82*TiB)))
con.commit()
(R/"updates").mkdir(exist_ok=True); (R/"updates"/"compose-update-20261214-0400.log").write_text("[books] pulling…\nchaptarr: up to date\ncalibre-web-automated: updated v3.1.4 → v3.1.5\nhealthcheck OK after 22s\n[sec-suite] pull failed: ghcr.io rate limit (will retry)\n")
print("ok")
