#!/usr/bin/env python3
import sys
sys.path.insert(0, "/opt/portal-auth")
from app import database as db

for u in ("admin", "demo", "zhengliqi"):
    p = db.get_chap_password(u)
    print("%s: %s" % (u, repr(p)))
