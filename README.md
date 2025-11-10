# Nmap to Services

A tool for parsing nmap scan results and organizing discovered hosts by service type. Perfect for penetration testing workflows where you need to quickly identify hosts running specific services.

## Features

- **Service-based organization**: Automatically groups IPs by detected services (HTTP, SSH, FTP, SMB, etc.)
- **Port-based files**: Creates files for common ports (21, 22, 80, 443, 3389, etc.)
- **Logical groupings**:
  - `windows-hosts.txt` - Hosts with SMB, RDP, or other Windows indicators
  - `linux-hosts.txt` - Hosts with SSH, NFS, or other Linux/Unix indicators
  - `web-hosts.txt` - All web servers (HTTP/HTTPS on any port: 80, 443, 8080, 8443, etc.)
  - `database-hosts.txt` - Database servers (MySQL, PostgreSQL, MSSQL, MongoDB, etc.)
  - `mail-hosts.txt` - Mail servers (SMTP, IMAP, POP3)
  - `file-transfer-hosts.txt` - FTP, SFTP, TFTP servers
  - `remote-access-hosts.txt` - SSH, RDP, VNC, Telnet
- **Duplicate removal**: Automatically deduplicates IPs across multiple scan files
- **Sorted output**: IPs are sorted numerically for easy reading

## Usage

### Basic Usage

1. Run your nmap scans as usual:
```bash
sudo nmap -sSV -v 10.10.10.0/24 | tee range10.10.10-nmap.txt
sudo nmap -sSV -v 192.168.1.0/24 | tee range192.168.1-nmap.txt
```

2. Process all nmap files in a directory:
```bash
./process-nmap-scans.sh /path/to/nmap/files
```

Or if nmap files are in the current directory:
```bash
./process-nmap-scans.sh
```

3. Find your organized results in the `services/` directory

### Advanced Usage

Specify custom input and output directories:
```bash
./process-nmap-scans.sh /path/to/nmap/scans /path/to/output
```

### Direct AWK Usage

If you want to process a single file directly:
```bash
awk -f parse-nmap.awk scan-results.txt
```

## Output Files

The tool generates multiple types of output files:

### Individual Service Files
- `ssh.txt` - Hosts running SSH
- `http.txt` - Hosts running HTTP
- `https.txt` - Hosts running HTTPS
- `ftp.txt` - Hosts running FTP
- `smtp.txt` - Hosts running SMTP
- `smb.txt` or `microsoft-ds.txt` - Hosts running SMB
- And many more based on detected services...

### Port-Specific Files
- `port-21-ftp.txt`
- `port-22-ssh.txt`
- `port-80-http.txt`
- `port-443-https.txt`
- `port-445-smb.txt`
- `port-3389-rdp.txt`
- etc.

### Category Files
- `windows-hosts.txt` - Likely Windows machines (SMB/RDP/NetBIOS/MSRPC)
- `linux-hosts.txt` - Likely Linux/Unix machines (SSH/NFS)
- `web-hosts.txt` - All web servers (ports 80, 443, 8000, 8080, 8443, 8888, 9090, 9443)
- `database-hosts.txt` - Database servers (MySQL, PostgreSQL, MSSQL, MongoDB, Redis, etc.)
- `mail-hosts.txt` - Mail servers (SMTP, POP3, IMAP on various ports)
- `file-transfer-hosts.txt` - FTP, SFTP, TFTP servers
- `remote-access-hosts.txt` - Remote access services (SSH, RDP, VNC, Telnet)

## Common Ports Detected

The script recognizes and categorizes the following common ports:

**Web Services**: 80, 443, 8000, 8008, 8080, 8443, 8888, 9090, 9443

**Windows Services**: 135 (MSRPC), 139 (NetBIOS), 445 (SMB), 3389 (RDP), 5985/5986 (WinRM)

**Database Services**: 1433 (MSSQL), 1521 (Oracle), 3306 (MySQL), 5432 (PostgreSQL), 6379 (Redis), 27017-27019 (MongoDB)

**Mail Services**: 25 (SMTP), 110 (POP3), 143 (IMAP), 465 (SMTPS), 587 (Submission), 993 (IMAPS), 995 (POP3S)

**File Transfer**: 20/21 (FTP), 69 (TFTP), 989/990 (FTPS)

**Remote Access**: 22 (SSH), 23 (Telnet), 3389 (RDP), 5900-5902 (VNC)

## Requirements

- `awk` (gawk or mawk)
- `bash`
- `sort` (standard Unix utility)

## Example Workflow

```bash
# 1. Run your nmap scans during a pentest
sudo nmap -sSV -v 10.10.10.0/24 | tee range10-nmap.txt
sudo nmap -sSV -v 10.10.11.0/24 | tee range11-nmap.txt
sudo nmap -sSV -v 10.10.12.0/24 | tee range12-nmap.txt

# 2. Process all scans
./process-nmap-scans.sh .

# 3. Use the results for targeted testing
# Test all Windows hosts for SMB vulnerabilities
cat services/windows-hosts.txt | while read ip; do
    echo "Testing $ip for SMB vulnerabilities..."
    # Your SMB testing commands here
done

# Test all web servers
cat services/web-hosts.txt | while read ip; do
    echo "Scanning $ip for web vulnerabilities..."
    # Your web testing commands here
done

# Access all SSH servers
cat services/ssh.txt
```

## Tips

- The script works best with nmap's `-sSV` flags for service detection
- Use `-v` (verbose) flag in nmap for more detailed output
- The script handles both hostname and IP-only nmap outputs
- All IPs are automatically deduplicated and sorted
- Files are only created for services that are actually discovered

## File Naming

The script automatically sanitizes service names for filenames, replacing special characters with underscores. For example:
- `microsoft-ds` (SMB service) becomes `microsoft-ds.txt`
- `http-proxy` becomes `http-proxy.txt`

## Contributing

Feel free to extend the script by adding more service categories or port mappings in the `parse-nmap.awk` file.

## License

Free to use for penetration testing and security research.
