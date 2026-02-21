#!/usr/bin/env python3
"""
DarkSec LabZ - Database Scanner Pro
Advanced Pentest Tool for Finding Exposed Databases
For authorized security testing only.
"""

import requests
import argparse
import sys
import re
import os
import json
import socket
import threading
import time
import hashlib
from urllib.parse import urljoin, urlparse, quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Set
from datetime import datetime
from pathlib import Path

# Disable SSL warnings
requests.packages.urllib3.disable_warnings()

class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    NEON = '\033[38;5;51m'
    PURPLE = '\033[38;5;201m'

class AdvancedDatabaseScanner:
    def __init__(self, target: str, output_dir: str = ".", threads: int = 30, timeout: int = 10,
                 download: bool = False, aggressive: bool = False, callback=None):
        self.target = target if target.startswith('http') else f'http://{target}'
        self.output_dir = output_dir
        self.threads = threads
        self.timeout = timeout
        self.download = download
        self.aggressive = aggressive
        self.callback = callback
        self.findings: List[Dict] = []
        self.checked_urls: Set[str] = set()
        self.vulnerabilities: List[Dict] = []
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 KHTML/Gecko Chrome/120.0.0.0 Safari/537.36'
        })
        self.start_time = None
        self.progress = {"current": 0, "total": 0, "status": "Initializing...", "phase": "init"}

    # Comprehensive database patterns (200+ patterns)
    DB_FILES = [
        # SQL dumps - common
        'backup.sql', 'database.sql', 'db.sql', 'dump.sql', 'mysql.sql', 'data.sql', 'site.sql',
        'backup.sql.gz', 'database.sql.gz', 'db.sql.gz', 'dump.sql.gz', 'data.sql.gz',
        'backup.sql.bz2', 'database.sql.bz2', 'db.sql.bz2', 'dump.sql.bz2',
        'backup.sql.tar.gz', 'database.sql.tar.gz', 'db.sql.tar.gz', 'dump.sql.tar.gz',
        'backup.sql.zip', 'database.sql.zip', 'db.sql.zip', 'dump.sql.zip',

        # CMS specific
        'wordpress.sql', 'wp.sql', 'wp-backup.sql', 'wp_backup.sql', 'wp-db.sql',
        'joomla.sql', 'drupal.sql', 'magento.sql', 'prestashop.sql', 'opencart.sql',
        'shopify.sql', 'woocommerce.sql', 'oscommerce.sql',

        # Dated/versioned backups
        '2024.sql', '2025.sql', 'backup_2024.sql', 'backup_2025.sql', 'backup-2024.sql',
        'db_2024.sql', 'db_2025.sql', 'database-2024.sql', 'database-2025.sql',
        'jan_2024.sql', 'jan_2025.sql', '01_2024.sql', '01_2025.sql',

        # Generic/production names
        'users.sql', 'prod.sql', 'production.sql', 'dev.sql', 'development.sql', 'staging.sql',
        'db_backup.sql', 'database_backup.sql', 'backup_db.sql', 'full_backup.sql',
        '1.sql', '2.sql', '3.sql', 'test.sql', 'old.sql', 'new.sql', 'final.sql',
        'localhost.sql', 'local.sql', 'live.sql', 'server.sql', 'main.sql',

        # Archive formats
        'backup.zip', 'database.zip', 'db.zip', 'sql.zip', 'site.zip', 'www.zip',
        'backup.tar.gz', 'database.tar.gz', 'db.tar.gz', 'site.tar.gz', 'www.tar.gz',
        'backup.tar', 'database.tar', 'db.tar', 'backup.tgz', 'database.tgz',
        'backup.rar', 'database.rar', 'db.rar', 'backup.7z', 'database.7z', 'db.7z',
        'backup.tar.bz2', 'database.tar.bz2', 'db.tar.bz2',

        # SQLite databases
        'backup.db', 'database.db', 'data.db', 'sqlite.db', 'db.db', 'main.db',
        'backup.sqlite', 'database.sqlite', 'data.sqlite', 'app.sqlite', 'application.sqlite',
        'backup.sqlite3', 'database.sqlite3', 'data.sqlite3', 'app.sqlite3',
        'production.db', 'prod.db', 'dev.db', 'test.db',

        # Other database formats
        'backup.bak', 'database.bak', 'db.bak', 'data.bak', 'sql.bak',
        'backup.mdb', 'database.mdb', 'db.mdb', 'data.mdb',
        'backup.accdb', 'database.accdb', 'db.accdb', 'data.accdb',

        # Config/credential files
        'config.php.bak', 'wp-config.php.bak', 'configuration.php.bak',
        'config.inc.php.bak', 'settings.php.bak', 'database.php.bak',
        '.env', '.env.backup', '.env.old', '.env.production', '.env.local', '.env.dev',
        'credentials.json', 'database.yml', 'database.yaml', 'db.yml', 'db.yaml',

        # Docker/Container configs
        'docker-compose.yml', 'docker-compose.yaml', '.dockerenv',
        'Dockerfile', 'docker-compose.override.yml',

        # Git exposed files
        '.git/config', '.git/HEAD', '.git/index', '.git/logs/HEAD',

        # Cloud configs
        '.aws/credentials', '.aws/config', 'credentials.db',

        # CI/CD
        'jenkins.sql', 'gitlab.sql', 'bamboo.sql', 'circleci.yml', '.gitlab-ci.yml',

        # Backup tools
        'mysqldump.sql', 'pgdump.sql', 'mongodump', 'dump.rdb', 'appendonly.aof',
    ]

    # Extended backup directories (100+)
    BACKUP_DIRS = [
        'backup', 'backups', 'back', 'bak', 'backup_files', 'backup-files',
        'old', 'oldsite', 'old-site', 'old_site', '_old', '__old',
        'db', 'database', 'databases', 'data', 'Data', 'DB', 'Database',
        'sql', 'SQL', 'dump', 'dumps', 'export', 'exports', 'Export',
        'temp', 'tmp', 'temporary', '_backup', '.backup', '_bak', '__backup',
        'archive', 'archives', 'Archive', 'files', 'Files', 'downloads', 'Downloads',
        'admin/backup', 'admin/backups', 'administrator/backup', 'admin/db',
        'assets/backup', 'includes/backup', 'lib/backup', 'libraries/backup',
        'backup-db', 'db-backup', 'database-backup', 'db_backup', 'backup_db',
        'public/backup', 'public/backups', 'public/db', 'public/database',
        'www/backup', 'www/backups', 'www/db', 'www/database',
        'htdocs/backup', 'httpdocs/backup', 'html/backup',
        'web/backup', 'webroot/backup', 'www_root/backup',
        '_old', '_tmp', '_test', '_archive', '_backups',
        'backup_files', 'db_backups', 'sql_backups', 'database_backups',
        'private/backup', 'private/backups', 'private/db',
        'secure/backup', 'confidential/backup',
        'app/backup', 'application/backup', 'src/backup',
        'storage/backup', 'storage/database', 'storage/db',
        'var/backup', 'var/backups', 'var/db',
        'config/backup', 'conf/backup', 'cfg/backup',
        'test', 'testing', 'dev', 'development', 'stage', 'staging',
        '.git', '.svn', '.hg', '.bzr',
        'upload', 'uploads', 'Upload', 'Uploads', 'uploaded_files',
    ]

    # Admin panels (150+)
    ADMIN_PANELS = [
        # phpMyAdmin variants
        'phpmyadmin', 'phpMyAdmin', 'pma', 'PMA', 'myadmin', 'MyAdmin', 'PHPMyAdmin',
        'phpmyadmin2', 'phpmyadmin3', 'phpmyadmin4', 'phpmyadmin5',
        'admin/phpmyadmin', 'db/phpmyadmin', 'mysql/phpmyadmin', 'database/phpmyadmin',
        'pma2024', 'pma2025', 'phpMyAdmin-5', 'phpMyAdmin-4',
        '_phpmyadmin', 'phpmyadmin_', 'pmaold', 'pmanew',

        # Adminer
        'adminer.php', 'adminer', 'adminer-4.8.1.php', 'adminer.html',
        'admin/adminer.php', 'db/adminer.php', 'database/adminer.php',
        'adminer-4.8.1-en.php', 'adminer-mysql.php',

        # Other DB management
        'phpminiadmin.php', 'sqlbuddy', 'sql-buddy', 'phpliteadmin.php',
        'phppgadmin', 'phpredisadmin', 'RedisDesktopManager', 'phpMyBackupPro',

        # MongoDB tools
        'mongoadmin', 'mongo-express', 'mongoexpress', 'mongo_express',
        'admin-mongo', 'adminmongo', 'rockmongo', 'RockMongo',
        'mongo', 'mongodb', 'mongodb-admin',

        # PostgreSQL
        'pgadmin', 'pgadmin4', 'pgadmin3', 'pgweb', 'phppgadmin',
        'postgres', 'postgresql',

        # Redis
        'redis-commander', 'rediscommander', 'redis-admin',
        'phpredmin', 'redismanager',

        # Generic admin
        'admin', 'administrator', 'administration', 'admin.php', 'admin.html', 'admin.asp',
        'admin/index.php', 'admin/login.php', 'admin/admin.php', 'admin/home.php',
        'admin/dashboard.php', 'admin/db.php', 'admin/database.php',
        'administrator/index.php', 'administrator/login.php',
        'adminpanel', 'admin-panel', 'admin_panel', 'admincp', 'admin_area',
        'control', 'controlpanel', 'control-panel', 'control_panel',

        # Control panels
        'cpanel', 'cPanel', 'whm', 'WHM', 'directadmin', 'webmin', 'Webmin',
        'plesk', 'Plesk', 'ispconfig', 'ISPConfig', 'virtualmin',

        # CMS admin
        'wp-admin', 'wp-login.php', 'wordpress/wp-admin',
        'administrator', 'joomla/administrator', 'drupal/admin',
        'ghost/admin', 'admin/cms', 'cms/admin',

        # Database consoles
        'console', 'dbconsole', 'db-console', 'sql-console', 'sqlconsole',
        'db_console', 'database_console', 'query',

        # API management
        'api/admin', 'api/console', 'api-docs', 'swagger', 'swagger-ui',
        'graphql', 'graphiql', 'graphql-playground',

        # Backend admin
        'backend', 'backend/admin', 'back-end', 'backoffice', 'back-office',
        'manage', 'manager', 'management', 'manager/admin',

        # API endpoints
        'api/database', 'api/db', 'api/backup', 'api/export', 'api/dump',
        'rest/database', 'v1/database', 'v2/database',
    ]

    # Database ports (extended)
    DB_PORTS = {
        'MongoDB': [27017, 27018, 27019, 28017],
        'MySQL': [3306, 3307],
        'PostgreSQL': [5432, 5433],
        'MSSQL': [1433, 1434],
        'Redis': [6379, 6380],
        'Elasticsearch': [9200, 9300],
        'CouchDB': [5984, 6984],
        'Cassandra': [9042, 9160],
        'InfluxDB': [8086],
        'RethinkDB': [28015, 29015],
        'Neo4j': [7474, 7687],
        'OrientDB': [2424, 2480],
        'ArangoDB': [8529],
        'Memcached': [11211],
    }

    # GraphQL common endpoints
    GRAPHQL_ENDPOINTS = [
        'graphql', 'graphql/', 'api/graphql', 'v1/graphql', 'v2/graphql',
        'query', 'api/query', 'gql', 'api/gql',
    ]

    # Common API paths
    API_PATHS = [
        'api', 'api/v1', 'api/v2', 'api/v3', 'rest', 'rest/v1',
        'graphql', 'api/graphql', 'v1/api', 'v2/api',
    ]

    def update_progress(self, status: str, current: int = None, total: int = None, phase: str = None):
        """Update progress"""
        if current is not None:
            self.progress["current"] = current
        if total is not None:
            self.progress["total"] = total
        if phase is not None:
            self.progress["phase"] = phase
        self.progress["status"] = status
        if self.callback:
            self.callback(self.progress)

    def print_banner(self):
        """DarkSec LabZ Retro Banner"""
        banner = f"""
{Colors.NEON}╔════════════════════════════════════════════════════════════════════╗
║  ██████╗  █████╗ ██████╗ ██╗  ██╗███████╗███████╗ ██████╗        ║
║  ██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝██╔════╝██╔════╝██╔════╝        ║
║  ██║  ██║███████║██████╔╝█████╔╝ ███████╗█████╗  ██║             ║
║  ██║  ██║██╔══██║██╔══██╗██╔═██╗ ╚════██║██╔══╝  ██║             ║
║  ██████╔╝██║  ██║██║  ██║██║  ██╗███████║███████╗╚██████╗        ║
║  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝ ╚═════╝        ║
║                                                                    ║
║  ██╗      █████╗ ██████╗ ███████╗    ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓  ║
║  ██║     ██╔══██╗██╔══██╗╚══███╔╝    ▓ DATABASE SCANNER PRO  ▓  ║
║  ██║     ███████║██████╔╝  ███╔╝     ▓ Version 3.0 - ADVANCED ▓  ║
║  ██║     ██╔══██║██╔══██╗ ███╔╝      ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓  ║
║  ███████╗██║  ██║██████╔╝███████╗                                ║
║  ╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝                                ║
╚════════════════════════════════════════════════════════════════════╝{Colors.ENDC}

{Colors.PURPLE}┌─[ TARGET INFO ]───────────────────────────────────────────────────┐{Colors.ENDC}
{Colors.OKBLUE}│ Target:     {self.target:<55} │
│ Threads:    {self.threads:<55} │
│ Mode:       {'AGGRESSIVE' if self.aggressive else 'STANDARD':<55} │
│ Download:   {'ENABLED' if self.download else 'DISABLED':<55} │{Colors.ENDC}
{Colors.PURPLE}└───────────────────────────────────────────────────────────────────┘{Colors.ENDC}

{Colors.WARNING}[!] FOR AUTHORIZED SECURITY TESTING ONLY [!]{Colors.ENDC}
"""
        print(banner)

    def check_url(self, url: str, check_type: str) -> Dict:
        """Advanced URL checker with deep analysis"""
        if url in self.checked_urls:
            return None
        self.checked_urls.add(url)

        try:
            response = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=True)

            if response.status_code == 200:
                content_type = response.headers.get('Content-Type', '')
                content_length = len(response.content)

                # Deep content analysis
                signatures = self._deep_analysis(response.content, content_type, url, response.headers)

                if content_length > 30 or signatures:
                    severity = self._calculate_severity(signatures, content_length)

                    return {
                        'url': url,
                        'status': response.status_code,
                        'type': check_type,
                        'size': content_length,
                        'content_type': content_type,
                        'content': response.content if self.download else None,
                        'signatures': signatures,
                        'severity': severity,
                        'headers': dict(response.headers),
                        'timestamp': datetime.now().isoformat(),
                        'hash': hashlib.sha256(response.content).hexdigest()[:16]
                    }
        except requests.exceptions.RequestException:
            pass
        return None

    def _deep_analysis(self, content: bytes, content_type: str, url: str, headers: dict) -> List[str]:
        """Deep content signature analysis"""
        signatures = []

        try:
            preview = content[:2000].lower()

            # SQL Analysis
            if b'create table' in preview or b'insert into' in preview:
                signatures.append('SQL Dump')
            if b'drop table' in preview or b'alter table' in preview:
                signatures.append('DDL Statements')
            if b'mysqldump' in preview or b'-- mysql dump' in preview:
                signatures.append('MySQL Dump')
            if b'pg_dump' in preview or b'postgresql' in preview:
                signatures.append('PostgreSQL Dump')
            if b'sqlite' in preview or b'sqlite_sequence' in preview:
                signatures.append('SQLite Database')
            if b'use `' in preview or b'use [' in preview:
                signatures.append('Database Selection')

            # Credentials detection
            if b'password' in preview or b'passwd' in preview:
                signatures.append('Contains Passwords')
            if b'api_key' in preview or b'apikey' in preview or b'api-key' in preview:
                signatures.append('API Keys Found')
            if b'secret' in preview or b'token' in preview:
                signatures.append('Secrets/Tokens')
            if b'aws_access_key' in preview or b'aws_secret' in preview:
                signatures.append('AWS Credentials')

            # Archive signatures
            if content[:2] == b'PK':
                signatures.append('ZIP Archive')
            if content[:2] == b'\x1f\x8b':
                signatures.append('GZIP Archive')
            if content[:4] == b'Rar!':
                signatures.append('RAR Archive')
            if content[:6] == b"7z\xbc\xaf'\x1c":
                signatures.append('7-Zip Archive')
            if content[:5] == b'ustar':
                signatures.append('TAR Archive')

            # Database file signatures
            if b'SQLite format' in content[:100]:
                signatures.append('SQLite DB File')
            if b'Standard Jet DB' in content[:100] or b'Standard ACE DB' in content[:100]:
                signatures.append('MS Access Database')

            # Environment files
            if b'DB_HOST' in preview or b'DB_PASSWORD' in preview:
                signatures.append('Environment Config')
            if b'DATABASE_URL' in preview or b'MONGODB_URI' in preview:
                signatures.append('Database Connection String')

            # Docker/Config files
            if b'dockerfile' in preview or b'from ' in preview[:200]:
                signatures.append('Docker Config')
            if b'services:' in preview and b'image:' in preview:
                signatures.append('Docker Compose')

            # Git repository
            if b'[core]' in preview and b'repositoryformatversion' in preview:
                signatures.append('Git Config')
            if url.endswith('.git/config') or url.endswith('.git/HEAD'):
                signatures.append('Git Repository Exposed')

            # Check headers for sensitive info
            if 'application/x-sql' in content_type or 'text/x-sql' in content_type:
                signatures.append('SQL Content-Type')
            if 'octet-stream' in content_type and any(ext in url for ext in ['.sql', '.db', '.dump']):
                signatures.append('Binary Database File')

        except:
            pass

        return signatures

    def _calculate_severity(self, signatures: List[str], size: int) -> str:
        """Calculate finding severity"""
        critical_sigs = ['MySQL Dump', 'PostgreSQL Dump', 'Contains Passwords', 'API Keys Found',
                        'AWS Credentials', 'Database Connection String', 'Git Repository Exposed']
        high_sigs = ['SQL Dump', 'SQLite Database', 'Secrets/Tokens', 'Environment Config']

        if any(sig in signatures for sig in critical_sigs):
            return 'CRITICAL'
        if any(sig in signatures for sig in high_sigs) or size > 1000000:
            return 'HIGH'
        if signatures and size > 10000:
            return 'MEDIUM'
        return 'LOW'

    def check_directory_listing(self, url: str) -> Dict:
        """Enhanced directory listing detection"""
        try:
            response = self.session.get(url, timeout=self.timeout, verify=False)
            if response.status_code == 200:
                content = response.text.lower()

                indicators = ['index of', 'parent directory', '[dir]', 'directory listing',
                             '[to parent directory]', 'name</th>', 'last modified']

                if any(indicator in content for indicator in indicators):
                    # Extract all interesting files
                    db_files = re.findall(r'href="([^"]*\.(?:sql|db|sqlite|bak|zip|tar\.gz|gz|dump|env|yml|yaml|conf|config|json))"', content, re.I)

                    return {
                        'url': url,
                        'status': response.status_code,
                        'type': 'Directory Listing',
                        'size': len(response.content),
                        'content_type': response.headers.get('Content-Type', ''),
                        'files_found': db_files,
                        'file_count': len(db_files),
                        'severity': 'HIGH' if db_files else 'MEDIUM',
                        'timestamp': datetime.now().isoformat()
                    }
        except requests.exceptions.RequestException:
            pass
        return None

    def check_graphql(self, url: str) -> Dict:
        """Check for GraphQL introspection"""
        introspection_query = {
            "query": "{ __schema { types { name } } }"
        }

        try:
            response = self.session.post(url, json=introspection_query, timeout=self.timeout, verify=False)
            if response.status_code == 200 and 'data' in response.text:
                data = response.json()
                if '__schema' in str(data):
                    return {
                        'url': url,
                        'status': response.status_code,
                        'type': 'GraphQL Introspection',
                        'size': len(response.content),
                        'content_type': 'application/json',
                        'severity': 'HIGH',
                        'data': str(data)[:500],
                        'timestamp': datetime.now().isoformat()
                    }
        except:
            pass
        return None

    def check_api_endpoints(self, url: str) -> List[Dict]:
        """Check common API endpoints for exposure"""
        findings = []
        api_tests = [
            ('/users', 'GET'),
            ('/admin/users', 'GET'),
            ('/api/users', 'GET'),
            ('/api/v1/users', 'GET'),
            ('/api/config', 'GET'),
            ('/api/database', 'GET'),
            ('/api/dump', 'GET'),
            ('/api/backup', 'GET'),
            ('/.env', 'GET'),
            ('/config.json', 'GET'),
            ('/database.json', 'GET'),
        ]

        for path, method in api_tests:
            try:
                test_url = urljoin(url, path)
                response = self.session.request(method, test_url, timeout=self.timeout, verify=False)
                if response.status_code == 200:
                    findings.append({
                        'url': test_url,
                        'status': response.status_code,
                        'type': 'API Endpoint Exposed',
                        'method': method,
                        'size': len(response.content),
                        'severity': 'MEDIUM',
                        'timestamp': datetime.now().isoformat()
                    })
            except:
                pass

        return findings

    def check_port(self, host: str, port: int, service: str) -> Dict:
        """Advanced port checking with banner grabbing"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()

            if result == 0:
                banner = self._get_advanced_banner(host, port, service)
                version = self._extract_version(banner) if banner else None

                return {
                    'url': f'{host}:{port}',
                    'status': 'Open',
                    'type': f'{service} Port',
                    'service': service,
                    'port': port,
                    'size': 0,
                    'content_type': service,
                    'banner': banner,
                    'version': version,
                    'severity': 'CRITICAL',
                    'timestamp': datetime.now().isoformat()
                }
        except Exception:
            pass
        return None

    def _get_advanced_banner(self, host: str, port: int, service: str) -> str:
        """Advanced banner grabbing"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((host, port))

            # Service-specific probes
            if service == 'Redis':
                sock.send(b'INFO\r\n')
            elif service == 'MongoDB':
                sock.send(b'\x3a\x00\x00\x00')
            elif service == 'MySQL':
                pass  # MySQL sends banner automatically
            else:
                sock.send(b'\n')

            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            return banner.strip()
        except:
            return None

    def _extract_version(self, banner: str) -> str:
        """Extract version from banner"""
        if not banner:
            return None
        version_match = re.search(r'(\d+\.\d+\.\d+)', banner)
        return version_match.group(1) if version_match else None

    def scan_database_files(self):
        """Scan for database files with enhanced patterns"""
        self.update_progress("Scanning for database files...", phase="files")
        print(f"\n{Colors.NEON}[*] Phase 1: Scanning for database files...{Colors.ENDC}")

        urls_to_check = []

        # Root level
        for db_file in self.DB_FILES:
            urls_to_check.append((urljoin(self.target, db_file), 'Database File'))

        # In backup directories
        for backup_dir in self.BACKUP_DIRS:
            for db_file in self.DB_FILES[:50]:  # Limit to top 50 per dir
                urls_to_check.append((urljoin(self.target, f'{backup_dir}/{db_file}'), 'Database File'))

        # Aggressive mode - more patterns
        if self.aggressive:
            prefixes = ['old_', 'new_', 'temp_', 'test_', 'dev_', 'prod_', 'backup_', 'archive_']
            suffixes = ['_backup', '_old', '_new', '_copy', '_final']
            for prefix in prefixes:
                for db_file in self.DB_FILES[:30]:
                    urls_to_check.append((urljoin(self.target, f'{prefix}{db_file}'), 'Database File'))
            for suffix in suffixes:
                for db_file in ['database.sql', 'backup.sql', 'db.sql']:
                    base = db_file.replace('.sql', '')
                    urls_to_check.append((urljoin(self.target, f'{base}{suffix}.sql'), 'Database File'))

        total = len(urls_to_check)
        self.update_progress(f"Scanning {total} database file patterns...", 0, total, "files")

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.check_url, url, check_type): url for url, check_type in urls_to_check}

            for i, future in enumerate(as_completed(futures)):
                self.update_progress(f"Database files: {i+1}/{total}", i+1, total, "files")
                result = future.result()
                if result:
                    self.findings.append(result)
                    self.print_finding(result)

    def scan_admin_panels(self):
        """Scan for admin panels"""
        self.update_progress("Scanning for admin panels...", phase="admin")
        print(f"\n{Colors.NEON}[*] Phase 2: Scanning for admin panels...{Colors.ENDC}")

        urls_to_check = []
        for panel in self.ADMIN_PANELS:
            urls_to_check.append((urljoin(self.target, panel), 'Admin Panel'))
            urls_to_check.append((urljoin(self.target, panel + '/'), 'Admin Panel'))

        total = len(urls_to_check)
        self.update_progress(f"Scanning {total} admin panel locations...", 0, total, "admin")

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.check_url, url, check_type): url for url, check_type in urls_to_check}

            for i, future in enumerate(as_completed(futures)):
                self.update_progress(f"Admin panels: {i+1}/{total}", i+1, total, "admin")
                result = future.result()
                if result:
                    self.findings.append(result)
                    self.print_finding(result)

    def scan_directory_listings(self):
        """Scan for directory listings"""
        self.update_progress("Scanning for directory listings...", phase="directories")
        print(f"\n{Colors.NEON}[*] Phase 3: Scanning for directory listings...{Colors.ENDC}")

        dirs_to_check = self.BACKUP_DIRS + ['uploads', 'files', 'download', 'downloads',
                                             'assets', 'static', 'media', 'content']

        total = len(dirs_to_check)
        self.update_progress(f"Scanning {total} directories...", 0, total, "directories")

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.check_directory_listing, urljoin(self.target, d + '/')): d for d in dirs_to_check}

            for i, future in enumerate(as_completed(futures)):
                self.update_progress(f"Directories: {i+1}/{total}", i+1, total, "directories")
                result = future.result()
                if result:
                    self.findings.append(result)
                    self.print_finding(result)

                    # Follow up on found files
                    if result.get('files_found'):
                        for file in result['files_found'][:10]:  # Limit to 10 per directory
                            file_url = urljoin(result['url'], file)
                            file_result = self.check_url(file_url, 'File from Listing')
                            if file_result:
                                self.findings.append(file_result)
                                self.print_finding(file_result)

    def scan_database_ports(self):
        """Scan for exposed database ports"""
        self.update_progress("Scanning database ports...", phase="ports")
        print(f"\n{Colors.NEON}[*] Phase 4: Scanning for database ports...{Colors.ENDC}")

        parsed = urlparse(self.target)
        host = parsed.hostname or parsed.path.split('/')[0]

        all_ports = []
        for service, ports in self.DB_PORTS.items():
            for port in ports:
                all_ports.append((host, port, service))

        total = len(all_ports)
        self.update_progress(f"Scanning {total} database ports...", 0, total, "ports")

        with ThreadPoolExecutor(max_workers=min(self.threads, 15)) as executor:
            futures = {executor.submit(self.check_port, h, p, s): (h, p, s) for h, p, s in all_ports}

            for i, future in enumerate(as_completed(futures)):
                self.update_progress(f"Ports: {i+1}/{total}", i+1, total, "ports")
                result = future.result()
                if result:
                    self.findings.append(result)
                    self.print_finding(result)

    def scan_graphql_endpoints(self):
        """Scan for GraphQL endpoints"""
        self.update_progress("Scanning GraphQL endpoints...", phase="graphql")
        print(f"\n{Colors.NEON}[*] Phase 5: Scanning for GraphQL endpoints...{Colors.ENDC}")

        for endpoint in self.GRAPHQL_ENDPOINTS:
            url = urljoin(self.target, endpoint)
            result = self.check_graphql(url)
            if result:
                self.findings.append(result)
                self.print_finding(result)

    def scan_api_exposure(self):
        """Scan for exposed APIs"""
        self.update_progress("Scanning API exposure...", phase="api")
        print(f"\n{Colors.NEON}[*] Phase 6: Scanning for API exposure...{Colors.ENDC}")

        api_findings = self.check_api_endpoints(self.target)
        for finding in api_findings:
            self.findings.append(finding)
            self.print_finding(finding)

    def print_finding(self, finding: Dict):
        """Print finding with severity colors"""
        severity = finding.get('severity', 'LOW')
        severity_colors = {
            'CRITICAL': Colors.FAIL,
            'HIGH': Colors.WARNING,
            'MEDIUM': Colors.OKBLUE,
            'LOW': Colors.OKGREEN
        }

        color = severity_colors.get(severity, Colors.OKGREEN)
        size_str = f"{finding['size'] / 1024:.2f} KB" if finding['size'] > 1024 else f"{finding['size']} bytes"

        print(f"{color}[+] {severity}: {finding['type']}{Colors.ENDC}")
        print(f"    URL: {finding['url']}")
        print(f"    Size: {size_str}")

        if finding.get('signatures'):
            print(f"    Signatures: {', '.join(finding['signatures'])}")
        if finding.get('version'):
            print(f"    Version: {finding['version']}")
        if finding.get('file_count'):
            print(f"    Files Found: {finding['file_count']}")

    def download_findings(self):
        """Download all found files"""
        if not self.download or not self.findings:
            return

        self.update_progress("Downloading findings...", phase="download")
        print(f"\n{Colors.NEON}[*] Downloading findings...{Colors.ENDC}")

        os.makedirs(self.output_dir, exist_ok=True)
        downloaded = 0

        for finding in self.findings:
            if finding.get('content'):
                parsed = urlparse(finding['url'])
                filename = os.path.basename(parsed.path) or 'index.html'
                filename = re.sub(r'[^\w\-_\.]', '_', filename)

                # Add severity prefix
                severity = finding.get('severity', 'LOW')
                filename = f"{severity}_{filename}"

                filepath = os.path.join(self.output_dir, filename)

                counter = 1
                while os.path.exists(filepath):
                    name, ext = os.path.splitext(filename)
                    filepath = os.path.join(self.output_dir, f"{name}_{counter}{ext}")
                    counter += 1

                with open(filepath, 'wb') as f:
                    f.write(finding['content'])
                print(f"{Colors.OKGREEN}[+] Downloaded: {filepath}{Colors.ENDC}")
                downloaded += 1

        print(f"{Colors.OKGREEN}[+] Downloaded {downloaded} files{Colors.ENDC}")

    def save_report(self):
        """Save comprehensive JSON report"""
        if not self.findings:
            return

        os.makedirs(self.output_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = os.path.join(self.output_dir, f'darksec_scan_{timestamp}.json')

        report_data = []
        for finding in self.findings:
            f = finding.copy()
            if 'content' in f and f['content']:
                f['content_size'] = len(f['content'])
                del f['content']
            report_data.append(f)

        summary = self._generate_summary()

        report = {
            'scanner': 'DarkSec LabZ - Database Scanner Pro v3.0',
            'target': self.target,
            'scan_time': timestamp,
            'duration': time.time() - self.start_time if self.start_time else 0,
            'findings_count': len(self.findings),
            'summary': summary,
            'findings': report_data,
        }

        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)

        print(f"\n{Colors.OKCYAN}[*] Report saved to: {report_file}{Colors.ENDC}")
        return report_file

    def _generate_summary(self) -> Dict:
        """Generate comprehensive summary"""
        summary = {
            'total_findings': len(self.findings),
            'by_type': {},
            'by_severity': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
            'total_size': 0,
            'critical_findings': [],
            'signatures_found': set(),
        }

        for f in self.findings:
            # Count by type
            ftype = f['type']
            summary['by_type'][ftype] = summary['by_type'].get(ftype, 0) + 1

            # Count by severity
            severity = f.get('severity', 'LOW')
            summary['by_severity'][severity] += 1

            # Total size
            summary['total_size'] += f.get('size', 0)

            # Critical findings
            if severity in ['CRITICAL', 'HIGH']:
                summary['critical_findings'].append({
                    'url': f['url'],
                    'type': f['type'],
                    'severity': severity,
                    'size': f['size']
                })

            # Collect signatures
            if f.get('signatures'):
                summary['signatures_found'].update(f['signatures'])

        summary['signatures_found'] = list(summary['signatures_found'])
        return summary

    def run(self):
        """Run all scans"""
        self.start_time = time.time()
        self.print_banner()

        try:
            self.scan_database_files()
            self.scan_admin_panels()
            self.scan_directory_listings()
            self.scan_database_ports()
            self.scan_graphql_endpoints()
            self.scan_api_exposure()

            # Summary
            duration = time.time() - self.start_time
            summary = self._generate_summary()

            print(f"\n{Colors.PURPLE}{'='*70}{Colors.ENDC}")
            print(f"{Colors.BOLD}{Colors.NEON}SCAN COMPLETE!{Colors.ENDC} (Duration: {duration:.2f}s)")
            print(f"{Colors.PURPLE}{'='*70}{Colors.ENDC}")
            print(f"\n{Colors.OKGREEN}Total Findings: {len(self.findings)}{Colors.ENDC}")

            if self.findings:
                print(f"\n{Colors.WARNING}Severity Breakdown:{Colors.ENDC}")
                for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                    count = summary['by_severity'][sev]
                    if count > 0:
                        color = {
                            'CRITICAL': Colors.FAIL,
                            'HIGH': Colors.WARNING,
                            'MEDIUM': Colors.OKBLUE,
                            'LOW': Colors.OKGREEN
                        }[sev]
                        print(f"  {color}[{sev}]{Colors.ENDC}: {count}")

                print(f"\n{Colors.NEON}Findings by Type:{Colors.ENDC}")
                for t, count in sorted(summary['by_type'].items(), key=lambda x: x[1], reverse=True):
                    print(f"  - {t}: {count}")

                if summary['signatures_found']:
                    print(f"\n{Colors.PURPLE}Signatures Detected:{Colors.ENDC}")
                    for sig in summary['signatures_found'][:10]:
                        print(f"  • {sig}")

                if self.download:
                    self.download_findings()

                self.save_report()
            else:
                print(f"{Colors.WARNING}No exposed databases or admin panels found.{Colors.ENDC}")

            self.update_progress("Scan complete!", len(self.findings), len(self.findings), "complete")

        except KeyboardInterrupt:
            print(f"\n{Colors.FAIL}[!] Scan interrupted by user{Colors.ENDC}")
            sys.exit(1)

        return self.findings


# ============================================================================
# WEB UI - Flask Application with DarkSec LabZ Retro Theme
# ============================================================================

def create_web_ui():
    """Create Flask web interface with retro theme"""
    try:
        from flask import Flask, render_template_string, request, jsonify, send_file
    except ImportError:
        print(f"{Colors.FAIL}[!] Flask not installed. Install with: pip install flask{Colors.ENDC}")
        sys.exit(1)

    app = Flask(__name__)
    app.config['SECRET_KEY'] = 'darksec-labz-scanner-v3'

    active_scans = {}

    HTML_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>DarkSec LabZ - Database Scanner Pro</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link href="https://fonts.googleapis.com/css2?family=VT323&family=Share+Tech+Mono&display=swap" rel="stylesheet">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        @keyframes scanline {
            0% { transform: translateY(-100%); }
            100% { transform: translateY(100vh); }
        }

        @keyframes flicker {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.95; }
        }

        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.6; }
        }

        @keyframes glitch {
            0% { transform: translate(0); }
            20% { transform: translate(-2px, 2px); }
            40% { transform: translate(-2px, -2px); }
            60% { transform: translate(2px, 2px); }
            80% { transform: translate(2px, -2px); }
            100% { transform: translate(0); }
        }

        body {
            font-family: 'Share Tech Mono', 'VT323', monospace;
            background: #000;
            color: #0f0;
            min-height: 100vh;
            position: relative;
            overflow-x: hidden;
            background-image:
                repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0, 255, 0, 0.03) 2px, rgba(0, 255, 0, 0.03) 4px);
        }

        body::before {
            content: '';
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: repeating-linear-gradient(
                0deg,
                rgba(0, 0, 0, 0.15),
                rgba(0, 0, 0, 0.15) 1px,
                transparent 1px,
                transparent 2px
            );
            pointer-events: none;
            z-index: 999;
            animation: flicker 0.15s infinite;
        }

        .scanline {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 10px;
            background: linear-gradient(
                to bottom,
                transparent,
                rgba(0, 255, 0, 0.1),
                transparent
            );
            animation: scanline 6s linear infinite;
            pointer-events: none;
            z-index: 1000;
        }

        .container {
            max-width: 1600px;
            margin: 0 auto;
            padding: 20px;
            position: relative;
            z-index: 1;
        }

        .header {
            text-align: center;
            padding: 20px;
            border: 2px solid #0f0;
            background: rgba(0, 20, 0, 0.8);
            margin-bottom: 30px;
            box-shadow: 0 0 20px rgba(0, 255, 0, 0.3);
            position: relative;
        }

        .header::before {
            content: '';
            position: absolute;
            top: -2px;
            left: -2px;
            right: -2px;
            bottom: -2px;
            background: linear-gradient(45deg, #0f0, #0ff, #f0f, #0f0);
            z-index: -1;
            filter: blur(5px);
            opacity: 0.3;
        }

        .logo {
            font-family: 'VT323', monospace;
            font-size: 4em;
            font-weight: bold;
            text-shadow:
                0 0 10px #0f0,
                0 0 20px #0f0,
                0 0 30px #0f0,
                0 0 40px #00ff00,
                0 0 50px #00ff00;
            letter-spacing: 5px;
            margin-bottom: 10px;
            animation: pulse 2s infinite;
        }

        .tagline {
            font-size: 1.3em;
            color: #0ff;
            text-shadow: 0 0 10px #0ff;
            letter-spacing: 3px;
        }

        .warning-banner {
            background: rgba(255, 0, 0, 0.2);
            border: 2px solid #f00;
            color: #f00;
            padding: 15px;
            text-align: center;
            font-size: 1.2em;
            margin-bottom: 30px;
            text-shadow: 0 0 10px #f00;
            animation: pulse 1.5s infinite;
        }

        .scan-form {
            background: rgba(0, 30, 0, 0.6);
            border: 2px solid #0f0;
            padding: 30px;
            margin-bottom: 30px;
            box-shadow: 0 0 20px rgba(0, 255, 0, 0.2);
        }

        .form-header {
            font-size: 1.8em;
            color: #0ff;
            margin-bottom: 20px;
            text-shadow: 0 0 10px #0ff;
            border-bottom: 1px solid #0f0;
            padding-bottom: 10px;
        }

        .form-group {
            margin-bottom: 20px;
        }

        label {
            display: block;
            margin-bottom: 8px;
            color: #0f0;
            font-size: 1.1em;
            text-shadow: 0 0 5px #0f0;
        }

        input[type="text"],
        input[type="number"] {
            width: 100%;
            padding: 12px;
            background: #000;
            border: 2px solid #0f0;
            color: #0f0;
            font-family: 'Share Tech Mono', monospace;
            font-size: 1.1em;
            transition: all 0.3s;
        }

        input:focus {
            outline: none;
            border-color: #0ff;
            box-shadow: 0 0 15px rgba(0, 255, 255, 0.5);
            color: #0ff;
        }

        .form-row {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
        }

        .checkbox-group {
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 10px;
            background: rgba(0, 20, 0, 0.5);
            border: 1px solid #0f0;
        }

        .checkbox-group input[type="checkbox"] {
            width: 20px;
            height: 20px;
            cursor: pointer;
            accent-color: #0f0;
        }

        .checkbox-group label {
            margin: 0;
            cursor: pointer;
        }

        .btn {
            background: #000;
            color: #0f0;
            padding: 15px 40px;
            border: 2px solid #0f0;
            font-size: 1.3em;
            font-family: 'VT323', monospace;
            cursor: pointer;
            width: 100%;
            text-transform: uppercase;
            letter-spacing: 3px;
            transition: all 0.3s;
            text-shadow: 0 0 10px #0f0;
            position: relative;
            overflow: hidden;
        }

        .btn::before {
            content: '';
            position: absolute;
            top: 50%;
            left: 50%;
            width: 0;
            height: 0;
            background: rgba(0, 255, 0, 0.3);
            transform: translate(-50%, -50%);
            transition: width 0.3s, height 0.3s;
        }

        .btn:hover::before {
            width: 100%;
            height: 100%;
        }

        .btn:hover {
            background: rgba(0, 255, 0, 0.2);
            box-shadow: 0 0 20px rgba(0, 255, 0, 0.5);
            transform: translateY(-2px);
        }

        .btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
            animation: pulse 1s infinite;
        }

        .progress {
            margin: 30px 0;
            display: none;
        }

        .progress.active {
            display: block;
        }

        .progress-header {
            font-size: 1.5em;
            color: #0ff;
            margin-bottom: 10px;
            text-shadow: 0 0 10px #0ff;
        }

        .progress-bar {
            width: 100%;
            height: 40px;
            background: #000;
            border: 2px solid #0f0;
            position: relative;
            overflow: hidden;
        }

        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg,
                rgba(0, 255, 0, 0.3),
                rgba(0, 255, 0, 0.6),
                rgba(0, 255, 0, 0.3)
            );
            border-right: 2px solid #0f0;
            transition: width 0.3s;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #0f0;
            font-size: 1.2em;
            font-weight: bold;
            text-shadow: 0 0 10px #0f0;
        }

        .progress-text {
            margin-top: 10px;
            color: #0ff;
            font-size: 1.1em;
            text-align: center;
        }

        .phase-indicator {
            display: flex;
            justify-content: space-between;
            margin-top: 15px;
            flex-wrap: wrap;
            gap: 10px;
        }

        .phase {
            padding: 5px 15px;
            border: 1px solid #0f0;
            background: rgba(0, 20, 0, 0.5);
            color: #0f0;
            font-size: 0.9em;
        }

        .phase.active {
            background: rgba(0, 255, 0, 0.3);
            box-shadow: 0 0 10px rgba(0, 255, 0, 0.5);
            animation: pulse 1s infinite;
        }

        .results {
            margin-top: 30px;
            display: none;
        }

        .results.active {
            display: block;
        }

        .results-header {
            font-size: 2em;
            color: #0ff;
            margin-bottom: 20px;
            text-shadow: 0 0 15px #0ff;
            border-bottom: 2px solid #0ff;
            padding-bottom: 10px;
        }

        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .stat-card {
            background: rgba(0, 30, 0, 0.6);
            border: 2px solid #0f0;
            padding: 20px;
            text-align: center;
            position: relative;
            overflow: hidden;
        }

        .stat-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: -100%;
            width: 100%;
            height: 100%;
            background: linear-gradient(90deg, transparent, rgba(0, 255, 0, 0.2), transparent);
            animation: shimmer 2s infinite;
        }

        @keyframes shimmer {
            0% { left: -100%; }
            100% { left: 100%; }
        }

        .stat-number {
            font-size: 3em;
            color: #0f0;
            font-family: 'VT323', monospace;
            text-shadow: 0 0 20px #0f0;
            margin-bottom: 10px;
        }

        .stat-label {
            color: #0ff;
            font-size: 1.1em;
            text-transform: uppercase;
            letter-spacing: 2px;
        }

        .severity-stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }

        .severity-card {
            padding: 15px;
            border: 2px solid;
            background: rgba(0, 0, 0, 0.5);
            text-align: center;
        }

        .severity-card.critical {
            border-color: #f00;
            color: #f00;
            box-shadow: 0 0 15px rgba(255, 0, 0, 0.3);
        }

        .severity-card.high {
            border-color: #fa0;
            color: #fa0;
            box-shadow: 0 0 15px rgba(255, 170, 0, 0.3);
        }

        .severity-card.medium {
            border-color: #ff0;
            color: #ff0;
            box-shadow: 0 0 15px rgba(255, 255, 0, 0.3);
        }

        .severity-card.low {
            border-color: #0f0;
            color: #0f0;
            box-shadow: 0 0 15px rgba(0, 255, 0, 0.3);
        }

        .findings {
            background: rgba(0, 20, 0, 0.4);
            border: 2px solid #0f0;
            padding: 20px;
        }

        .finding {
            border-left: 4px solid #0f0;
            padding: 20px;
            margin-bottom: 20px;
            background: rgba(0, 0, 0, 0.6);
            transition: all 0.3s;
            position: relative;
        }

        .finding:hover {
            transform: translateX(10px);
            box-shadow: 0 0 20px rgba(0, 255, 0, 0.3);
        }

        .finding.critical {
            border-left-color: #f00;
            background: rgba(50, 0, 0, 0.6);
        }

        .finding.high {
            border-left-color: #fa0;
            background: rgba(50, 30, 0, 0.6);
        }

        .finding.medium {
            border-left-color: #ff0;
            background: rgba(50, 50, 0, 0.6);
        }

        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: start;
            margin-bottom: 15px;
            flex-wrap: wrap;
            gap: 10px;
        }

        .finding-type {
            font-size: 1.3em;
            color: #0f0;
            text-shadow: 0 0 10px #0f0;
            font-family: 'VT323', monospace;
        }

        .finding.critical .finding-type {
            color: #f00;
            text-shadow: 0 0 10px #f00;
        }

        .finding.high .finding-type {
            color: #fa0;
            text-shadow: 0 0 10px #fa0;
        }

        .finding.medium .finding-type {
            color: #ff0;
            text-shadow: 0 0 10px #ff0;
        }

        .severity-badge {
            padding: 5px 15px;
            border: 2px solid;
            font-weight: bold;
            text-transform: uppercase;
            letter-spacing: 2px;
            animation: pulse 2s infinite;
        }

        .severity-badge.critical {
            border-color: #f00;
            color: #f00;
            box-shadow: 0 0 10px rgba(255, 0, 0, 0.5);
        }

        .severity-badge.high {
            border-color: #fa0;
            color: #fa0;
            box-shadow: 0 0 10px rgba(255, 170, 0, 0.5);
        }

        .severity-badge.medium {
            border-color: #ff0;
            color: #ff0;
            box-shadow: 0 0 10px rgba(255, 255, 0, 0.5);
        }

        .finding-url {
            color: #0ff;
            word-break: break-all;
            margin: 10px 0;
            font-family: 'Share Tech Mono', monospace;
            background: rgba(0, 0, 0, 0.8);
            padding: 10px;
            border: 1px solid #0ff;
            text-shadow: 0 0 5px #0ff;
        }

        .finding-details {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 10px;
            margin-top: 15px;
        }

        .finding-detail {
            color: #0f0;
            padding: 8px;
            background: rgba(0, 20, 0, 0.5);
            border: 1px solid #0f0;
        }

        .finding-detail strong {
            color: #0ff;
        }

        .signatures {
            margin-top: 10px;
            padding: 10px;
            background: rgba(50, 0, 50, 0.5);
            border: 1px solid #f0f;
        }

        .signature-tag {
            display: inline-block;
            padding: 3px 10px;
            margin: 3px;
            background: rgba(255, 0, 255, 0.2);
            border: 1px solid #f0f;
            color: #f0f;
            font-size: 0.9em;
        }

        .empty-state {
            text-align: center;
            padding: 60px 20px;
            color: #0f0;
            font-size: 1.5em;
            text-shadow: 0 0 10px #0f0;
        }

        .footer {
            text-align: center;
            padding: 30px;
            margin-top: 50px;
            border-top: 2px solid #0f0;
            color: #0ff;
            font-size: 1.1em;
            text-shadow: 0 0 10px #0ff;
        }

        @media (max-width: 768px) {
            .logo {
                font-size: 2.5em;
            }

            .form-row {
                grid-template-columns: 1fr;
            }

            .stats {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <div class="scanline"></div>

    <div class="container">
        <div class="header">
            <div class="logo">DARKSEC LABZ</div>
            <div class="tagline">DATABASE SCANNER PRO v3.0</div>
        </div>

        <div class="warning-banner">
            ⚠️ AUTHORIZED SECURITY TESTING ONLY ⚠️
        </div>

        <div class="scan-form">
            <div class="form-header">&gt; CONFIGURE SCAN</div>

            <div class="form-group">
                <label>&gt; TARGET URL</label>
                <input type="text" id="target" placeholder="https://target.com" required>
            </div>

            <div class="form-row">
                <div class="form-group">
                    <label>&gt; THREADS</label>
                    <input type="number" id="threads" value="30" min="1" max="100">
                </div>

                <div class="form-group">
                    <label>&gt; TIMEOUT (SEC)</label>
                    <input type="number" id="timeout" value="10" min="1" max="30">
                </div>
            </div>

            <div class="form-row">
                <div class="checkbox-group">
                    <input type="checkbox" id="download">
                    <label for="download">DOWNLOAD FILES</label>
                </div>

                <div class="checkbox-group">
                    <input type="checkbox" id="aggressive">
                    <label for="aggressive">AGGRESSIVE MODE</label>
                </div>
            </div>

            <button class="btn" onclick="startScan()" id="scanBtn">
                &gt; INITIATE SCAN
            </button>
        </div>

        <div class="progress" id="progress">
            <div class="progress-header">&gt; SCANNING IN PROGRESS...</div>
            <div class="progress-bar">
                <div class="progress-fill" id="progressFill" style="width: 0%;">
                    <span id="progressPercent">0%</span>
                </div>
            </div>
            <div class="progress-text" id="progressText">Initializing...</div>

            <div class="phase-indicator">
                <div class="phase" data-phase="init">INIT</div>
                <div class="phase" data-phase="files">DB FILES</div>
                <div class="phase" data-phase="admin">ADMIN PANELS</div>
                <div class="phase" data-phase="directories">DIRECTORIES</div>
                <div class="phase" data-phase="ports">PORTS</div>
                <div class="phase" data-phase="graphql">GRAPHQL</div>
                <div class="phase" data-phase="api">API</div>
            </div>
        </div>

        <div class="results" id="results">
            <div class="results-header">&gt; SCAN RESULTS</div>

            <div class="stats" id="stats"></div>

            <div class="severity-stats" id="severityStats"></div>

            <div class="findings" id="findings">
                <div class="empty-state">NO DATA</div>
            </div>
        </div>

        <div class="footer">
            DarkSec LabZ © 2025 | Advanced Penetration Testing Tools
        </div>
    </div>

    <script>
        let scanInterval = null;

        function startScan() {
            const target = document.getElementById('target').value;
            if (!target) {
                alert('PLEASE ENTER TARGET URL');
                return;
            }

            const data = {
                target: target,
                threads: parseInt(document.getElementById('threads').value),
                timeout: parseInt(document.getElementById('timeout').value),
                download: document.getElementById('download').checked,
                aggressive: document.getElementById('aggressive').checked
            };

            document.getElementById('scanBtn').disabled = true;
            document.getElementById('scanBtn').textContent = '> SCANNING...';
            document.getElementById('progress').classList.add('active');
            document.getElementById('results').classList.remove('active');

            fetch('/scan', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(data)
            })
            .then(response => response.json())
            .then(data => {
                if (data.scan_id) {
                    pollResults(data.scan_id);
                }
            })
            .catch(error => {
                alert('ERROR: ' + error);
                resetUI();
            });
        }

        function pollResults(scanId) {
            scanInterval = setInterval(() => {
                fetch('/results/' + scanId)
                .then(response => response.json())
                .then(data => {
                    updateProgress(data.progress);

                    if (data.complete) {
                        clearInterval(scanInterval);
                        displayResults(data.findings);
                        resetUI();
                    }
                });
            }, 1000);
        }

        function updateProgress(progress) {
            if (!progress) return;

            const percent = progress.total > 0 ?
                Math.round((progress.current / progress.total) * 100) : 0;

            document.getElementById('progressFill').style.width = percent + '%';
            document.getElementById('progressPercent').textContent = percent + '%';
            document.getElementById('progressText').textContent = progress.status;

            // Update phase indicators
            document.querySelectorAll('.phase').forEach(p => p.classList.remove('active'));
            if (progress.phase) {
                const activePhase = document.querySelector(`[data-phase="${progress.phase}"]`);
                if (activePhase) activePhase.classList.add('active');
            }
        }

        function displayResults(findings) {
            document.getElementById('results').classList.add('active');

            // Calculate statistics
            const stats = {
                total: findings.length,
                byType: {},
                bySeverity: {CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0},
                totalSize: 0,
                signatures: new Set()
            };

            findings.forEach(f => {
                stats.byType[f.type] = (stats.byType[f.type] || 0) + 1;
                stats.bySeverity[f.severity || 'LOW']++;
                stats.totalSize += f.size || 0;
                if (f.signatures) {
                    f.signatures.forEach(sig => stats.signatures.add(sig));
                }
            });

            // Display main stats
            const statsHTML = `
                <div class="stat-card">
                    <div class="stat-number">${findings.length}</div>
                    <div class="stat-label">Total Findings</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number">${Object.keys(stats.byType).length}</div>
                    <div class="stat-label">Types Found</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number">${formatSize(stats.totalSize)}</div>
                    <div class="stat-label">Total Size</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number">${stats.signatures.size}</div>
                    <div class="stat-label">Signatures</div>
                </div>
            `;
            document.getElementById('stats').innerHTML = statsHTML;

            // Display severity stats
            const severityHTML = Object.entries(stats.bySeverity)
                .filter(([_, count]) => count > 0)
                .map(([sev, count]) => `
                    <div class="severity-card ${sev.toLowerCase()}">
                        <div style="font-size: 2em; margin-bottom: 5px;">${count}</div>
                        <div>${sev}</div>
                    </div>
                `).join('');
            document.getElementById('severityStats').innerHTML = severityHTML;

            // Display findings
            if (findings.length === 0) {
                document.getElementById('findings').innerHTML = `
                    <div class="empty-state">NO VULNERABILITIES DETECTED</div>
                `;
                return;
            }

            const findingsHTML = findings
                .sort((a, b) => {
                    const sevOrder = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3};
                    return sevOrder[a.severity || 'LOW'] - sevOrder[b.severity || 'LOW'];
                })
                .map(f => {
                const severity = (f.severity || 'LOW').toLowerCase();
                return `
                    <div class="finding ${severity}">
                        <div class="finding-header">
                            <div class="finding-type">${f.type}</div>
                            <div class="severity-badge ${severity}">${f.severity || 'LOW'}</div>
                        </div>
                        <div class="finding-url">${f.url}</div>
                        <div class="finding-details">
                            <div class="finding-detail">
                                <strong>Size:</strong> ${formatSize(f.size)}
                            </div>
                            <div class="finding-detail">
                                <strong>Type:</strong> ${f.content_type || 'N/A'}
                            </div>
                            ${f.version ? `
                            <div class="finding-detail">
                                <strong>Version:</strong> ${f.version}
                            </div>
                            ` : ''}
                            ${f.file_count ? `
                            <div class="finding-detail">
                                <strong>Files:</strong> ${f.file_count}
                            </div>
                            ` : ''}
                        </div>
                        ${f.signatures && f.signatures.length ? `
                        <div class="signatures">
                            <strong style="color: #f0f;">SIGNATURES:</strong><br>
                            ${f.signatures.map(sig => `<span class="signature-tag">${sig}</span>`).join('')}
                        </div>
                        ` : ''}
                    </div>
                `;
            }).join('');

            document.getElementById('findings').innerHTML = findingsHTML;
        }

        function formatSize(bytes) {
            if (bytes === 0) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        function resetUI() {
            document.getElementById('scanBtn').disabled = false;
            document.getElementById('scanBtn').textContent = '> INITIATE SCAN';
            document.querySelectorAll('.phase').forEach(p => p.classList.remove('active'));
        }
    </script>
</body>
</html>
    '''

    @app.route('/')
    def index():
        return render_template_string(HTML_TEMPLATE)

    @app.route('/scan', methods=['POST'])
    def scan():
        data = request.json
        scan_id = str(time.time())

        def scan_callback(progress):
            active_scans[scan_id]['progress'] = progress

        active_scans[scan_id] = {
            'complete': False,
            'findings': [],
            'progress': {}
        }

        def run_scan():
            scanner = AdvancedDatabaseScanner(
                target=data['target'],
                threads=data.get('threads', 30),
                timeout=data.get('timeout', 10),
                download=data.get('download', False),
                aggressive=data.get('aggressive', False),
                callback=scan_callback
            )
            findings = scanner.run()
            active_scans[scan_id]['findings'] = findings
            active_scans[scan_id]['complete'] = True

        thread = threading.Thread(target=run_scan)
        thread.daemon = True
        thread.start()

        return jsonify({'scan_id': scan_id})

    @app.route('/results/<scan_id>')
    def results(scan_id):
        if scan_id not in active_scans:
            return jsonify({'error': 'Scan not found'}), 404

        scan_data = active_scans[scan_id]
        return jsonify({
            'complete': scan_data['complete'],
            'findings': scan_data['findings'],
            'progress': scan_data['progress']
        })

    return app


def main():
    parser = argparse.ArgumentParser(
        description='DarkSec LabZ - Database Scanner Pro v3.0',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # CLI Mode
  %(prog)s -u https://target.com
  %(prog)s -u target.com -t 50 -d --aggressive
  %(prog)s -u https://target.com -o /tmp/scans --download

  # Web UI Mode
  %(prog)s --web
  %(prog)s --web --port 8080 --host 0.0.0.0
        '''
    )

    parser.add_argument('-u', '--url', help='Target URL to scan')
    parser.add_argument('-t', '--threads', type=int, default=30, help='Number of threads (default: 30)')
    parser.add_argument('-o', '--output', default='.', help='Output directory (default: current)')
    parser.add_argument('-d', '--download', action='store_true', help='Download found files')
    parser.add_argument('--timeout', type=int, default=10, help='Request timeout (default: 10)')
    parser.add_argument('--aggressive', action='store_true', help='Aggressive scan mode')
    parser.add_argument('--web', action='store_true', help='Start web UI mode')
    parser.add_argument('--port', type=int, default=5000, help='Web UI port (default: 5000)')
    parser.add_argument('--host', default='127.0.0.1', help='Web UI host (default: 127.0.0.1)')

    args = parser.parse_args()

    if args.web:
        print(f"{Colors.NEON}")
        print("╔════════════════════════════════════════════════════════╗")
        print("║         DarkSec LabZ - Database Scanner Pro           ║")
        print("║                    Web UI Mode                         ║")
        print("╚════════════════════════════════════════════════════════╝")
        print(f"{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Starting Web Interface...{Colors.ENDC}")
        print(f"{Colors.OKCYAN}Access at: http://{args.host}:{args.port}{Colors.ENDC}\n")
        app = create_web_ui()
        app.run(host=args.host, port=args.port, debug=False, threaded=True)
    else:
        if not args.url:
            parser.print_help()
            sys.exit(1)

        scanner = AdvancedDatabaseScanner(
            target=args.url,
            output_dir=args.output,
            threads=args.threads,
            timeout=args.timeout,
            download=args.download,
            aggressive=args.aggressive
        )

        scanner.run()


if __name__ == '__main__':
    main()
