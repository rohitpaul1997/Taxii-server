import uuid
from flask import Flask, request, jsonify, render_template, make_response
from flask_cors import CORS
from datetime import datetime
from functools import wraps
import database

app = Flask(__name__, template_folder='templates', static_folder='static')
CORS(app)

# Initialize Database
database.init_db()

# Custom TAXII Header
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"

# --- Authentication Helpers ---
def check_auth(username, password):
    return username == 'admin' and password == 'admin'

def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not check_auth(auth.username, auth.password):
            error_body = {
                "title": "Unauthorized",
                "description": "Invalid credentials. Please use basic authentication with username 'admin' and password 'admin'.",
                "http_status": "401",
                "error_code": "UNAUTHORIZED"
            }
            resp = make_response(jsonify(error_body), 401)
            resp.headers['WWW-Authenticate'] = 'Basic realm="TAXII 2.1 Server"'
            resp.headers['Content-Type'] = TAXII_MEDIA_TYPE
            return resp
        return f(*args, **kwargs)
    return decorated

# Helper to format TAXII response
def taxii_response(data, status_code=200):
    resp = make_response(jsonify(data), status_code)
    resp.headers['Content-Type'] = TAXII_MEDIA_TYPE
    return resp

def taxii_error(title, description, status_code, error_code):
    error_body = {
        "title": title,
        "description": description,
        "http_status": str(status_code),
        "error_code": error_code
    }
    return taxii_response(error_body, status_code)

# --- WEB DASHBOARD ROUTES ---
@app.route('/')
def dashboard():
    return render_template('index.html')

@app.route('/api/dashboard/stats')
def dashboard_stats():
    try:
        stats = database.get_stats()
        collections = database.get_collections()
        recent_objects = []
        for col in collections:
            objs = database.get_objects(col['id'])
            for o in objs:
                o['collection_title'] = col['title']
                o['collection_id'] = col['id']
                recent_objects.append(o)
        
        recent_objects.sort(key=lambda x: x.get('modified', ''), reverse=True)
        stats['recent_objects'] = recent_objects[:10]
        stats['collections'] = collections
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/dashboard/collections', methods=['POST'])
def create_collection():
    try:
        data = request.json
        if not data or 'title' not in data:
            return jsonify({"error": "Missing title"}), 400
        
        col_id = str(uuid.uuid4())
        title = data['title']
        description = data.get('description', '')
        database.add_collection(col_id, title, description)
        return jsonify({"status": "success", "collection_id": col_id})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# --- TAXII 2.1 COMPLIANT API ENDPOINTS ---

# 1. Server Discovery Endpoint
@app.route('/taxii2/', methods=['GET'])
@requires_auth
def discovery():
    base_url = request.url_root.rstrip('/')
    discovery_info = {
        "title": "ROHIT TAXII 2.1 Server",
        "description": "A fully functional STIX 2.1 compliant Threat Intelligence repository.",
        "contact": "admin@rohit.threat",
        "default": f"{base_url}/taxii2/api1/",
        "api_roots": [
            f"{base_url}/taxii2/api1/"
        ]
    }
    return taxii_response(discovery_info)

# 2. Get API Root Endpoint
@app.route('/taxii2/api1/', methods=['GET'])
@requires_auth
def api_root():
    root_info = {
        "title": "Default CTI API Root",
        "description": "Provides feeds containing indicators, threat actors, and campaign data.",
        "versions": ["taxii-2.1"],
        "max_content_length": 10485760
    }
    return taxii_response(root_info)

# 3. Get Collections Endpoint
@app.route('/taxii2/api1/collections/', methods=['GET'])
@requires_auth
def get_collections():
    collections = database.get_collections()
    response_data = {
        "collections": collections
    }
    return taxii_response(response_data)

# 4. Get Collection Details Endpoint
@app.route('/taxii2/api1/collections/<collection_id>/', methods=['GET'])
@requires_auth
def get_collection(collection_id):
    collection = database.get_collection(collection_id)
    if not collection:
        return taxii_error(
            "Collection Not Found",
            f"The collection with ID {collection_id} was not found on this server.",
            404,
            "NOT_FOUND"
        )
    return taxii_response(collection)

# 5. Get/Add Objects in a Collection
@app.route('/taxii2/api1/collections/<collection_id>/objects/', methods=['GET', 'POST'])
@requires_auth
def handle_objects(collection_id):
    collection = database.get_collection(collection_id)
    if not collection:
        return taxii_error(
            "Collection Not Found",
            f"The collection with ID {collection_id} was not found.",
            404,
            "NOT_FOUND"
        )
        
    if request.method == 'GET':
        match_id = request.args.get('match[id]')
        match_type = request.args.get('match[type]')
        added_after = request.args.get('added_after')
        
        objects = database.get_objects(collection_id, match_id, match_type, added_after)
        
        envelope = {
            "more": False,
            "objects": objects
        }
        return taxii_response(envelope)
        
    elif request.method == 'POST':
        if not collection.get('can_write', True):
            return taxii_error(
                "Write Permission Denied",
                "This collection is read-only and does not allow uploading objects.",
                403,
                "PERMISSION_DENIED"
            )
            
        data = request.json
        if not data or 'objects' not in data or not isinstance(data['objects'], list):
            return taxii_error(
                "Invalid Payload",
                "The POST request must contain a valid STIX 2.1 JSON envelope with an 'objects' list.",
                400,
                "INVALID_PAYLOAD"
            )
            
        stix_objects = data['objects']
        try:
            added_ids = database.add_objects(collection_id, stix_objects)
            
            now_str = datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')
            status_id = f"status--{uuid.uuid4()}"
            
            success_details = [{"id": oid, "version": now_str} for oid in added_ids]
            
            status_resource = {
                "id": status_id,
                "status": "completed",
                "request_timestamp": now_str,
                "total_count": len(stix_objects),
                "success_count": len(added_ids),
                "successes": success_details,
                "failure_count": len(stix_objects) - len(added_ids),
                "failures": [],
                "pending_count": 0,
                "pending_files": []
            }
            return taxii_response(status_resource, 202)
        except Exception as e:
            return taxii_error(
                "Internal Server Error",
                f"An error occurred while writing STIX objects: {str(e)}",
                500,
                "DATABASE_ERROR"
            )

# 6. Get Manifest Endpoint
@app.route('/taxii2/api1/collections/<collection_id>/manifest/', methods=['GET'])
@requires_auth
def get_manifest(collection_id):
    collection = database.get_collection(collection_id)
    if not collection:
        return taxii_error(
            "Collection Not Found",
            f"The collection with ID {collection_id} was not found.",
            404,
            "NOT_FOUND"
        )
        
    match_id = request.args.get('match[id]')
    match_type = request.args.get('match[type]')
    added_after = request.args.get('added_after')
    
    manifest_items = database.get_manifest(collection_id, match_id, match_type, added_after)
    
    manifest_response = {
        "more": False,
        "objects": manifest_items
    }
    return taxii_response(manifest_response)

if __name__ == '__main__':
    print("-" * 60)
    print("      ROHIT TAXII 2.1 Threat Intel Server Active")
    print("      Dashboard URL: http://127.0.0.1:5000/")
    print("      TAXII API URL: http://127.0.0.1:5000/taxii2/")
    print("      Credentials  : admin / admin")
    print("-" * 60)
    app.run(debug=True, host='0.0.0.0', port=5000)
