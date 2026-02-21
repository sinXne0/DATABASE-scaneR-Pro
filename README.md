# 🔍 DarkSec LabZ - Database Scanner Pro v3.0

<div align="center">

![Version](https://img.shields.io/badge/version-3.0-brightgreen)
![Python](https://img.shields.io/badge/python-3.8+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Maintained](https://img.shields.io/badge/maintained-yes-brightgreen)

**Advanced Database & Admin Panel Discovery Tool**

*For Authorized Security Testing Only*

[Features](#-features) • [Installation](#-installation) • [Usage](#-usage) • [Screenshots](#-screenshots) • [Legal](#-legal-disclaimer)

</div>

---

## 📋 Overview

DarkSec LabZ Database Scanner Pro is an advanced penetration testing tool designed to discover exposed databases, admin panels, and sensitive files on web applications. It features both a powerful CLI and a stunning retro-themed web interface.

### 🎯 What It Does

The scanner performs comprehensive reconnaissance across **6 scanning phases**:

1. **Database Files** - Scans 200+ file patterns for SQL dumps, backups, and database files
2. **Admin Panels** - Tests 150+ common admin panel locations (phpMyAdmin, Adminer, etc.)
3. **Directory Listings** - Detects exposed directories and automatically follows file links
4. **Database Ports** - Scans 30+ ports across 14 database services with banner grabbing
5. **GraphQL** - Tests for GraphQL introspection vulnerabilities
6. **API Endpoints** - Identifies exposed API endpoints and configuration files

---

## ✨ Features

### 🚀 Scanning Capabilities

- **200+ Database File Patterns**
  - SQL dumps (MySQL, PostgreSQL, SQLite, MSSQL)
  - Archive files (ZIP, GZIP, RAR, 7-Zip, TAR)
  - Backup files across 100+ common directories
  - CMS-specific databases (WordPress, Joomla, Drupal, etc.)

- **150+ Admin Panel Locations**
  - phpMyAdmin, Adminer, phpLiteAdmin
  - MongoDB Express, RockMongo, Redis Commander
  - Generic admin interfaces and control panels

- **14 Database Services**
  - MongoDB, MySQL, PostgreSQL, Redis
  - Elasticsearch, CouchDB, Neo4j
  - MSSQL, Cassandra, InfluxDB, and more

### 🔬 Advanced Analysis

- **Intelligent Signature Detection**
  - SQL dump identification
  - Password and API key detection
  - AWS credential discovery
  - Git repository exposure
  - Docker configuration files

- **Severity Scoring System**
  - **CRITICAL**: Passwords, API keys, AWS credentials, exposed Git repos
  - **HIGH**: SQL dumps, secrets, large databases (>1MB)
  - **MEDIUM**: Configuration files, smaller databases
  - **LOW**: General findings

- **Content Analysis**
  - SHA256 hashing of all findings
  - Archive format detection
  - Database version extraction
  - Automatic file type identification

### 🎨 Dual Interface

#### CLI Mode
- Color-coded terminal output
- Real-time progress tracking
- Detailed severity reporting
- JSON report generation

#### Web UI Mode
- **Retro Terminal Theme** - Authentic green phosphor CRT aesthetic
- **Visual Effects** - Scanlines, screen flicker, neon glow
- **Real-time Updates** - Live progress with phase indicators
- **Severity Color Coding** - RED/ORANGE/YELLOW/GREEN
- **Interactive Dashboard** - Statistics and detailed findings
- **DarkSec LabZ Branding** - Professional pentest look

---

## 📦 Installation

### Prerequisites

```bash
# Python 3.8 or higher
python3 --version

# Pip package manager
pip3 --version
```

### Install Dependencies

```bash
# Clone the repository
git clone https://github.com/darksec-labz/database-scanner-pro.git
cd database-scanner-pro

# Install required packages
pip3 install -r requirements.txt

# Make executable
chmod +x dbscan.py
```

### Requirements

Create a `requirements.txt` file:

```text
requests>=2.31.0
Flask>=3.0.0
```

---

## 🚀 Usage

### Quick Start

```bash
# CLI Scan
python3 dbscan.py -u https://target.com

# Web Interface
python3 dbscan.py --web
```

### CLI Mode Examples

```bash
# Basic scan
python3 dbscan.py -u https://example.com

# Aggressive scan with 50 threads
python3 dbscan.py -u https://example.com -t 50 --aggressive

# Download all findings
python3 dbscan.py -u https://example.com -d -o ./results

# Full power scan
python3 dbscan.py -u https://example.com -t 50 --aggressive -d -o ./results
```

### Web UI Mode

```bash
# Start on default port (5000)
python3 dbscan.py --web

# Custom port
python3 dbscan.py --web --port 8080

# Accessible from network
python3 dbscan.py --web --host 0.0.0.0 --port 8080
```

Then open your browser to `http://localhost:5000`

### Command Line Options

```
Options:
  -u, --url URL         Target URL to scan
  -t, --threads N       Number of threads (default: 30)
  -o, --output DIR      Output directory (default: current)
  -d, --download        Download found files
  --timeout SEC         Request timeout in seconds (default: 10)
  --aggressive          Enable aggressive scan mode
  --web                 Start web UI mode
  --port PORT           Web UI port (default: 5000)
  --host HOST           Web UI host (default: 127.0.0.1)
```

---

## 🔧 Shell Aliases (Optional)

Add these to your `~/.bashrc` or `~/.zshrc` for quick access:

```bash
# Database Scanner Aliases
alias sqlDB='python3 ~/tools/dbscan.py --web'
alias sqlDB-port='python3 ~/tools/dbscan.py --web --port'
alias sqlScan='python3 ~/tools/dbscan.py -u'
alias sqlScan-aggro='python3 ~/tools/dbscan.py --aggressive -t 30 -u'
alias sqlScan-download='python3 ~/tools/dbscan.py --download -o ~/Downloads/dbscan -u'
```

---

## 📊 Output

### JSON Reports

All scans generate comprehensive JSON reports:

```json
{
  "scanner": "DarkSec LabZ - Database Scanner Pro v3.0",
  "target": "https://example.com",
  "scan_time": "20250121_143022",
  "duration": 45.23,
  "findings_count": 12,
  "summary": {
    "total_findings": 12,
    "by_severity": {
      "CRITICAL": 2,
      "HIGH": 4,
      "MEDIUM": 3,
      "LOW": 3
    }
  },
  "findings": [...]
}
```

### Downloaded Files

Files are saved with severity prefixes:

```
CRITICAL_database.sql
HIGH_backup.sql.gz
MEDIUM_config.php.bak
```

---

## 📸 Screenshots

### CLI Mode
```
╔════════════════════════════════════════════════════════════════════╗
║  ██████╗  █████╗ ██████╗ ██╗  ██╗███████╗███████╗ ██████╗        ║
║  ██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝██╔════╝██╔════╝██╔════╝        ║
║  ██║  ██║███████║██████╔╝█████╔╝ ███████╗█████╗  ██║             ║
║  ██║  ██║██╔══██║██╔══██╗██╔═██╗ ╚════██║██╔══╝  ██║             ║
║  ██████╔╝██║  ██║██║  ██║██║  ██╗███████║███████╗╚██████╗        ║
║  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝ ╚═════╝        ║
╚════════════════════════════════════════════════════════════════════╝
```

### Web UI Features
- 🟢 Retro green phosphor CRT theme
- 📺 Animated scanlines
- ✨ Neon glow effects
- 📊 Real-time statistics
- 🎯 Severity-coded findings
- 📈 Phase progress indicators

---

## 🔍 What It Detects

### Database Files
- SQL dumps (.sql, .sql.gz, .sql.tar.gz)
- SQLite databases (.db, .sqlite, .sqlite3)
- MS Access databases (.mdb, .accdb)
- Database backups across 100+ directories
- Archive files (ZIP, TAR, RAR, 7-Zip)

### Admin Panels
- phpMyAdmin (20+ variants)
- Adminer
- MongoDB management tools
- PostgreSQL admin panels
- Redis commanders
- Generic admin interfaces

### Sensitive Files
- Environment configs (.env)
- Docker compose files
- Git repository exposure
- AWS/Cloud credentials
- API keys and tokens
- Database connection strings

### Database Ports
- MongoDB (27017-27019, 28017)
- MySQL (3306-3307)
- PostgreSQL (5432-5433)
- Redis (6379-6380)
- Elasticsearch (9200, 9300)
- And 9 more services...

---

## 🛡️ Security Features

### Built-in Protections

- **Path Traversal Prevention** - Sanitizes all file paths
- **Safe File Downloads** - Validates and sanitizes filenames
- **No Command Injection** - No shell command execution
- **Input Validation** - All user inputs are validated
- **Rate Limiting** - Configurable request throttling

### Code Security

✅ No `eval()` or `exec()` usage
✅ No shell command execution
✅ Proper input sanitization
✅ Type hints throughout codebase
✅ Exception handling on all network operations
✅ SSL verification disabled only for intentional pentest use

---

## ⚠️ Legal Disclaimer

**IMPORTANT: FOR AUTHORIZED SECURITY TESTING ONLY**

This tool is designed for authorized security testing, penetration testing, CTF competitions, and educational purposes. You must have explicit written permission to test any target.

### Authorized Use Cases
✅ Penetration testing with written authorization
✅ Security assessments of your own systems
✅ CTF competitions and challenges
✅ Educational and research purposes
✅ Bug bounty programs (follow their rules)

### Prohibited Use
❌ Unauthorized access to systems
❌ Scanning systems without permission
❌ Any malicious or illegal activities
❌ Violating terms of service

**The developers assume no liability and are not responsible for any misuse or damage caused by this tool. Use responsibly and ethically.**

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

### Development Setup

```bash
# Clone the repo
git clone https://github.com/darksec-labz/database-scanner-pro.git
cd database-scanner-pro

# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run tests
python3 -m pytest tests/
```

### Contribution Guidelines

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## 📝 Changelog

### Version 3.0 (2025-01-21)
- ✨ Complete rewrite with advanced scanning engine
- 🎨 Added retro terminal web UI with DarkSec LabZ branding
- 🔍 200+ database file patterns (was 60)
- 🚪 150+ admin panel locations (was 40)
- 🔌 30+ database ports across 14 services
- 🧠 Intelligent signature detection system
- 📊 Severity scoring (CRITICAL/HIGH/MEDIUM/LOW)
- 🔐 SHA256 hashing of findings
- 📈 Real-time progress tracking with phase indicators
- 🎯 GraphQL introspection detection
- 🌐 API endpoint fuzzing
- 📦 Archive format detection

### Version 2.0 (2024-12-15)
- Added web UI mode
- Enhanced pattern matching
- Multi-threading improvements

### Version 1.0 (2024-11-01)
- Initial release
- Basic CLI scanning

---

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

```
MIT License

Copyright (c) 2025 DarkSec LabZ

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 👥 Authors

**DarkSec LabZ**
- GitHub: [@darksec-labz](https://github.com/darksec-labz)
- Website: [darksec.uk](https://darksec.uk)

---

## 🙏 Acknowledgments

- Thanks to the security research community
- Inspired by classic pentest tools
- Built with ❤️ for ethical hackers

---

## 📞 Support

- 🐛 **Bug Reports**: [GitHub Issues](https://github.com/darksec-labz/database-scanner-pro/issues)
- 💬 **Discussions**: [GitHub Discussions](https://github.com/darksec-labz/database-scanner-pro/discussions)
- 📧 **Email**: security@darksec.uk

---

## ⭐ Star History

If you find this tool useful, please consider giving it a star! ⭐

---

<div align="center">

**[⬆ Back to Top](#-darksec-labz---database-scanner-pro-v30)**

Made with 💚 by DarkSec LabZ | © 2025

</div>
