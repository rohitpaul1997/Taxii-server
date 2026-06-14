import sqlite3
import json
import os
from datetime import datetime

DATABASE_PATH = os.path.join(os.path.dirname(__file__), 'taxii.db')

def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create Collections table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS collections (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT,
            can_read INTEGER DEFAULT 1,
            can_write INTEGER DEFAULT 1,
            media_types TEXT
        )
    ''')
    
    # Create Objects table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS objects (
            id TEXT,
            collection_id TEXT,
            type TEXT NOT NULL,
            spec_version TEXT DEFAULT '2.1',
            created TEXT NOT NULL,
            modified TEXT NOT NULL,
            date_added TEXT NOT NULL,
            object_data TEXT NOT NULL,
            PRIMARY KEY (id, modified, collection_id),
            FOREIGN KEY (collection_id) REFERENCES collections(id) ON DELETE CASCADE
        )
    ''')
    
    conn.commit()
    
    # Check if there is data already. If not, seed default data
    cursor.execute('SELECT COUNT(*) as count FROM collections')
    if cursor.fetchone()['count'] == 0:
        seed_default_data(conn)
        
    conn.close()

def seed_default_data(conn):
    cursor = conn.cursor()
    
    # Default Collection
    col_id = "91a7b524-656e-4ad5-b7f1-81d7403a7b60"
    cursor.execute('''
        INSERT INTO collections (id, title, description, can_read, can_write, media_types)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (
        col_id,
        "Default Threat Intel Feed",
        "A feed containing active indicators, threat actors, and campaign intelligence compiled from open source feeds.",
        1, 1,
        "application/taxii+json;version=2.1"
    ))
    
    # Mock STIX 2.1 objects
    now_str = datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')
    
    objects = [
        # Threat Actor
        {
            "type": "threat-actor",
            "spec_version": "2.1",
            "id": "threat-actor--dfc5031b-2621-4fa3-80e7-488f7b53e878",
            "created": "2026-06-14T00:00:00.000Z",
            "modified": "2026-06-14T00:00:00.000Z",
            "name": "Cozy Bear",
            "description": "Cozy Bear (also classified as APT29 or Midnight Blizzard) is a state-sponsored cyber espionage group known for target-specific operations.",
            "threat_actor_types": ["sponsor-state"],
            "aliases": ["APT29", "Nobelium", "Midnight Blizzard", "CozyDuke"],
            "first_seen": "2008-01-01T00:00:00Z"
        },
        # Malware
        {
            "type": "malware",
            "spec_version": "2.1",
            "id": "malware--34a2c0a3-f0d5-4ad9-a78b-d7db1ef4d0b1",
            "created": "2026-06-14T00:00:00.000Z",
            "modified": "2026-06-14T00:00:00.000Z",
            "name": "WellMess",
            "description": "WellMess is a lightweight malware family written in Go or .NET designed to execute command-line payloads and manage network proxy configurations.",
            "is_family": False,
            "malware_types": ["remote-access-trojan", "exfiltration"]
        },
        # Indicator 1
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--8e2e2d2b-17d4-4c77-bb89-400e1113c53a",
            "created": "2026-06-14T00:00:00.000Z",
            "modified": "2026-06-14T00:00:00.000Z",
            "name": "APT29 C2 Server IP Address",
            "description": "Malicious IP address associated with APT29 exfiltration servers.",
            "indicator_types": ["malicious-activity"],
            "pattern": "[ipv4-addr:value = '198.51.100.42']",
            "pattern_type": "stix",
            "valid_from": "2026-06-14T00:00:00Z",
            "confidence": 95
        },
        # Indicator 2
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--804f58c7-4569-4678-b3ba-2900ea1e847c",
            "created": "2026-06-14T00:00:00.000Z",
            "modified": "2026-06-14T00:00:00.000Z",
            "name": "APT29 Phishing Landing Page Domain",
            "description": "Domain name used by APT29 for credential harvesting payloads.",
            "indicator_types": ["compromised-credential-harvesting"],
            "pattern": "[domain-name:value = 'update-service-cozybear.net']",
            "pattern_type": "stix",
            "valid_from": "2026-06-14T00:00:00Z",
            "confidence": 88
        },
        # Campaign
        {
            "type": "campaign",
            "spec_version": "2.1",
            "id": "campaign--a879a20b-044e-4f51-b8ba-0a4db1e8a939",
            "created": "2026-06-14T00:00:00.000Z",
            "modified": "2026-06-14T00:00:00.000Z",
            "name": "Operation Bear Claw",
            "description": "A campaign targeting government institutions using spearphishing emails with malicious PDF attachments.",
            "aliases": ["Bear Claw"]
        },
        # Relationship: Threat Actor -> uses -> Malware
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": "relationship--c4c810d7-eb0c-40ad-a979-20b16f3918a2",
            "created": "2026-06-14T00:00:00.000Z",
            "modified": "2026-06-14T00:00:00.000Z",
            "relationship_type": "uses",
            "source_ref": "threat-actor--dfc5031b-2621-4fa3-80e7-488f7b53e878",
            "target_ref": "malware--34a2c0a3-f0d5-4ad9-a78b-d7db1ef4d0b1"
        },
        # Relationship: Threat Actor -> attributed-to -> Campaign
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": "relationship--10d9e03d-862d-45db-9c3f-c662e73c883e",
            "created": "2026-06-14T00:00:00.000Z",
            "modified": "2026-06-14T00:00:00.000Z",
            "relationship_type": "attributed-to",
            "source_ref": "campaign--a879a20b-044e-4f51-b8ba-0a4db1e8a939",
            "target_ref": "threat-actor--dfc5031b-2621-4fa3-80e7-488f7b53e878"
        },
        # Relationship: Indicator -> indicates -> Threat Actor
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": "relationship--efb14421-2bc1-4de2-bc5d-16f32e92c68a",
            "created": "2026-06-14T00:00:00.000Z",
            "modified": "2026-06-14T00:00:00.000Z",
            "relationship_type": "indicates",
            "source_ref": "indicator--8e2e2d2b-17d4-4c77-bb89-400e1113c53a",
            "target_ref": "threat-actor--dfc5031b-2621-4fa3-80e7-488f7b53e878"
        }
    ]
    
    for obj in objects:
        cursor.execute('''
            INSERT INTO objects (id, collection_id, type, spec_version, created, modified, date_added, object_data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            obj['id'],
            col_id,
            obj['type'],
            obj.get('spec_version', '2.1'),
            obj['created'],
            obj['modified'],
            now_str,
            json.dumps(obj)
        ))
        
    conn.commit()

def get_collections():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM collections')
    rows = cursor.fetchall()
    
    collections = []
    for row in rows:
        collections.append({
            "id": row["id"],
            "title": row["title"],
            "description": row["description"],
            "can_read": bool(row["can_read"]),
            "can_write": bool(row["can_write"]),
            "media_types": [x.strip() for x in row["media_types"].split(",")] if row["media_types"] else []
        })
    conn.close()
    return collections

def get_collection(collection_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM collections WHERE id = ?', (collection_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return {
            "id": row["id"],
            "title": row["title"],
            "description": row["description"],
            "can_read": bool(row["can_read"]),
            "can_write": bool(row["can_write"]),
            "media_types": [x.strip() for x in row["media_types"].split(",")] if row["media_types"] else []
        }
    return None

def add_collection(collection_id, title, description, can_read=True, can_write=True):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT OR REPLACE INTO collections (id, title, description, can_read, can_write, media_types)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (collection_id, title, description, 1 if can_read else 0, 1 if can_write else 0, "application/taxii+json;version=2.1"))
    conn.commit()
    conn.close()

def get_objects(collection_id, match_id=None, match_type=None, added_after=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    query = "SELECT object_data FROM objects WHERE collection_id = ?"
    params = [collection_id]
    
    if match_id:
        ids = [i.strip() for i in match_id.split(',')]
        query += " AND id IN ({})".format(','.join(['?'] * len(ids)))
        params.extend(ids)
        
    if match_type:
        types = [t.strip() for t in match_type.split(',')]
        query += " AND type IN ({})".format(','.join(['?'] * len(types)))
        params.extend(types)
        
    if added_after:
        query += " AND date_added > ?"
        params.append(added_after)
        
    cursor.execute(query, params)
    rows = cursor.fetchall()
    
    objects = []
    for row in rows:
        objects.append(json.loads(row['object_data']))
        
    conn.close()
    return objects

def add_objects(collection_id, stix_objects):
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')
    
    added_ids = []
    for obj in stix_objects:
        if not isinstance(obj, dict) or 'id' not in obj or 'type' not in obj:
            continue
            
        stix_id = obj['id']
        obj_type = obj['type']
        created = obj.get('created', now_str)
        modified = obj.get('modified', now_str)
        spec_version = obj.get('spec_version', '2.1')
        
        cursor.execute('''
            INSERT OR REPLACE INTO objects (id, collection_id, type, spec_version, created, modified, date_added, object_data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            stix_id,
            collection_id,
            obj_type,
            spec_version,
            created,
            modified,
            now_str,
            json.dumps(obj)
        ))
        added_ids.append(stix_id)
        
    conn.commit()
    conn.close()
    return added_ids

def get_manifest(collection_id, match_id=None, match_type=None, added_after=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    query = "SELECT id, date_added, modified FROM objects WHERE collection_id = ?"
    params = [collection_id]
    
    if match_id:
        ids = [i.strip() for i in match_id.split(',')]
        query += " AND id IN ({})".format(','.join(['?'] * len(ids)))
        params.extend(ids)
        
    if match_type:
        types = [t.strip() for t in match_type.split(',')]
        query += " AND type IN ({})".format(','.join(['?'] * len(types)))
        params.extend(types)
        
    if added_after:
        query += " AND date_added > ?"
        params.append(added_after)
        
    cursor.execute(query, params)
    rows = cursor.fetchall()
    
    manifest_items = []
    for row in rows:
        manifest_items.append({
            "id": row['id'],
            "date_added": row['date_added'],
            "version": row['modified'],
            "media_type": "application/stix+json;version=2.1"
        })
        
    conn.close()
    return manifest_items

def get_stats():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) as count FROM collections")
    col_count = cursor.fetchone()['count']
    
    cursor.execute("SELECT type, COUNT(*) as count FROM objects GROUP BY type")
    type_counts = {row['type']: row['count'] for row in cursor.fetchall()}
    
    cursor.execute("SELECT COUNT(DISTINCT id) as count FROM objects")
    obj_count = cursor.fetchone()['count']
    
    conn.close()
    return {
        "collections_count": col_count,
        "objects_count": obj_count,
        "types_distribution": type_counts
    }
