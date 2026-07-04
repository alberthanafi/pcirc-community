# Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
# PCIRC - Property & Configuration Inventory Resource Center

from datetime import datetime
from app import User, Zone, Site, NetworkRange

SITES = [
    ["Central","CBJ","TM Cyberjaya","CYBERJAYA NODE","192.168.2.0/24"],["Central","KJ","TM Kelana Jaya","KELANA JAYA NODE","192.168.10.0/24"],["Central","KLG","TM Klang","KLANG NODE", ""],["Central","BGI","TM Bangi","BANGI NODE", ""],["Central","BTU","TM Batu","BATU NODE", ""],["Central","BTR","TM Bandar Tun Razak","BANDAR TUN RAZAK NODE", ""],["Central","BRF","TM Brickfields","BRICKFIELDS NODE", ""],["Central","JRC","TM Jalan Raja Chulan","JALAN RAJA CHULAN NODE", ""],["Central","PJY","TM Putrajaya","PUTRAJAYA NODE", ""],["Central","WM","TM Wangsa Maju","WANGSA MAJU NODE", ""],
    ["North","AS","TM Alor Setar","ALOR SETAR NODE", ""],["North","IPH","TM Ipoh","IPOH NODE", ""],["North","KTR","TM Komtar","KOMTAR NODE", ""],["North","SJ","TM Seberang Jaya","SEBERANG JAYA NODE", ""],
    ["East","KTN","TM Kuantan","KUANTAN NODE", ""],["East","KTG","TM Kuala Terengganu","KUALA TERENGGANU NODE", ""],
    ["South","JB","TM Johor Bahru","JOHOR BAHRU NODE", ""],["South","KLU","TM Kluang","KLUANG NODE", ""],["South","MLK","TM Melaka","MELAKA NODE", ""],
    ["Sarawak / Sabah","KCH","TM Kuching","KUCHING NODE", ""],["Sarawak / Sabah","PNG","TM Penampang","PENAMPANG NODE", ""],
    ["HQ","SLCK","SLCK (Pulapol)","PULAPOL NODE", ""]
]

def seed_database(db, generate_password_hash):
    """Seed master data only. Product/asset details are intentionally empty."""
    users = [
        ("admin", "ChangeMe@123", "ADMIN", "ACTIVE"),
        ("superuser", "ChangeMe@123", "SUPERUSER", "ACTIVE"),
        ("technician", "ChangeMe@123", "TECHNICIAN", "ACTIVE"),
        ("viewer", "ChangeMe@123", "VIEWER", "ACTIVE"),
    ]
    for username, password, role, status in users:
        db.session.add(User(username=username, password_hash=generate_password_hash(password), role=role, status=status, password_expired=True, created_at=datetime.utcnow()))

    zones = {}
    for name in ["Central", "North", "East", "South", "Sarawak / Sabah", "HQ"]:
        zone = Zone(zone_name=name)
        db.session.add(zone)
        db.session.flush()
        zones[name] = zone

    site_by_code = {}
    for zone_name, code, name, node, subnet in SITES:
        site = Site(zone_id=zones[zone_name].id, site_code=code, site_name=name, node_name=node, management_subnet=subnet)
        db.session.add(site)
        db.session.flush()
        site_by_code[code] = site

    for code, base in [["CBJ", "192.168.2"], ["KJ", "192.168.10"]]:
        site = site_by_code[code]
        for start, end, purpose in [["10","49","INET SERVER MANAGEMENT"],["50","69","DRMS SERVER MANAGEMENT"],["100","149","iFILTER MANAGEMENT"],["150","199","CONSOLE AND iDRAC"],["210","229","3rd PARTY EQUIPMENT MANAGEMENT"],["240","253","NETWORK MANAGEMENT"]]:
            db.session.add(NetworkRange(site_id=site.id, range_start=f"{base}.{start}", range_end=f"{base}.{end}", purpose=purpose))

    db.session.commit()
