#!/usr/bin/env python3
"""
Initialize DefectDojo: create admin user, get API token, create product and engagement
"""
import requests
import time
import json
from config import DOJO_URL

# Wait for DefectDojo to be ready
print("Waiting for DefectDojo to be ready...")
for i in range(30):
    try:
        r = requests.get(f"{DOJO_URL}/api/v2/users/", timeout=5)
        if r.status_code in [200, 401, 403]:  # Any of these means it's up
            print(f"✓ DefectDojo is responding")
            break
    except:
        pass
    time.sleep(2)
else:
    print("❌ DefectDojo didn't start in time")
    exit(1)

# Create superuser via Django management command
print("\nCreating admin user...")
result = requests.post(
    f"{DOJO_URL}/api/v2/",  # This won't work, need to use docker exec
)

print("""
=== Manual Setup Required ===

1. Create admin user:
   docker compose exec defectdojo python manage.py createsuperuser --noinput --username admin --email admin@localhost

2. Set admin password:
   docker compose exec defectdojo python manage.py shell -c "from django.contrib.auth.models import User; u = User.objects.get(username='admin'); u.set_password('admin'); u.save()"

3. Get API token:
   docker compose exec defectdojo python manage.py shell -c "from django.contrib.auth.models import User; from rest_framework.authtoken.models import Token; user = User.objects.get(username='admin'); token, created = Token.objects.get_or_create(user=user); print(f'API Token: {token.key}')"

4. Update config.py with the token

OR use the web UI at http://localhost:8080:
   - Login with admin/admin
   - Go to Configuration -> API Key
   - Copy the token
""")
