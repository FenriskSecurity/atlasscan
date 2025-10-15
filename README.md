# Detecting Jira & Confluence Versions and Mapping Known CVEs

**Author: Youssef Azefzaf** 

## 📖 Description

This blogpost presents a tool that identifies the version of Atlassian Jira or Confluence application and maps the identified version to a local CVE database. The detection is primarily based on the presence of JavaScript files and SHA256 hashes. The tool first tries to get the version from application pages (if available); if it fails, it will try to get the version by matching files and file hashes. It also ****supports adding new versions**** and updating the ****CVE database**** for future detection and vulnerability mapping.

[All details here](https://fenrisk.com/atlasscan "Details")

## 🚀 Installation

### Installation Steps
1. Clone the repository:
   ```
   git clone https://github.com/FenriskSecurity/atlasscan.git
   ```
2. Navigate to the directory:
   ```
   cd atlasscan
   ```
3. Install dependencies:
   ```
   python3 -m pip install -r requirements.txt
   ```
4. Run the project:
   ```
   python3 atlasscan.py --detect http://jira.example.com jira
   ```
