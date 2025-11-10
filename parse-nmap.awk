#!/usr/bin/awk -f
# parse-nmap.awk - Parse nmap scan results and organize IPs by service
# Usage: awk -f parse-nmap.awk nmap-output.txt

BEGIN {
    current_ip = ""
}

# Extract IP address from scan report line
/^Nmap scan report for/ {
    # Extract IP - handles both "Nmap scan report for 10.10.10.1" and "Nmap scan report for hostname (10.10.10.1)"
    current_ip = ""
    for (i = 1; i <= NF; i++) {
        # Check if field contains IP in parentheses
        if ($i ~ /^\([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\)$/) {
            current_ip = $i
            gsub(/[()]/, "", current_ip)
            break
        }
        # Check if field is an IP address
        if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
            current_ip = $i
            break
        }
    }
    # Reset port arrays for this host
    delete ports
    delete services
    port_count = 0
}

# Parse port lines (e.g., "22/tcp   open  ssh         OpenSSH 7.4")
/^[0-9]+\/(tcp|udp).*open/ {
    if (current_ip == "") next

    port = $1
    gsub(/\/.*/, "", port)  # Extract just the port number

    # Get service name (could be in field 3 or derived from port)
    service = tolower($3)

    # Store port and service
    ports[port_count] = port
    services[port_count] = service
    port_count++

    # Track all unique IPs per service
    if (!(service in ips_by_service)) {
        ips_by_service[service] = current_ip
    } else if (ips_by_service[service] !~ current_ip) {
        ips_by_service[service] = ips_by_service[service] "\n" current_ip
    }

    # Track IPs by port number
    port_key = "port_" port
    if (!(port_key in ips_by_port)) {
        ips_by_port[port_key] = current_ip
    } else if (ips_by_port[port_key] !~ current_ip) {
        ips_by_port[port_key] = ips_by_port[port_key] "\n" current_ip
    }

    # Detect Windows hosts (SMB, RDP, WinRM, NetBIOS, etc.)
    if (service ~ /microsoft-ds|smb|netbios|msrpc|ms-wbt-server/ || port ~ /^(135|139|445|3389|5985|5986)$/) {
        if (!("windows" in ips_by_category)) {
            ips_by_category["windows"] = current_ip
        } else if (ips_by_category["windows"] !~ current_ip) {
            ips_by_category["windows"] = ips_by_category["windows"] "\n" current_ip
        }
    }

    # Web services (HTTP/HTTPS on various ports)
    if (service ~ /^(http|https|ssl|http-proxy|http-alt)/ || port ~ /^(80|443|8000|8008|8080|8443|8888|9090|9443)$/) {
        if (!("web" in ips_by_category)) {
            ips_by_category["web"] = current_ip
        } else if (ips_by_category["web"] !~ current_ip) {
            ips_by_category["web"] = ips_by_category["web"] "\n" current_ip
        }
    }

    # Linux/Unix indicators (SSH, NFS, etc.)
    if (service ~ /^(ssh|nfs|nfs_acl|rpcbind)/ || port ~ /^(22|111|2049)$/) {
        if (!("linux" in ips_by_category)) {
            ips_by_category["linux"] = current_ip
        } else if (ips_by_category["linux"] !~ current_ip) {
            ips_by_category["linux"] = ips_by_category["linux"] "\n" current_ip
        }
    }

    # Database services
    if (service ~ /^(mysql|postgresql|postgres|mssql|ms-sql|oracle|mongodb|redis|cassandra|couchdb)/ ||
        port ~ /^(1433|1521|3306|5432|5984|6379|7000|7001|9042|27017|27018|27019)$/) {
        if (!("database" in ips_by_category)) {
            ips_by_category["database"] = current_ip
        } else if (ips_by_category["database"] !~ current_ip) {
            ips_by_category["database"] = ips_by_category["database"] "\n" current_ip
        }
    }

    # Mail services
    if (service ~ /^(smtp|pop3|imap|submission)/ || port ~ /^(25|110|143|465|587|993|995)$/) {
        if (!("mail" in ips_by_category)) {
            ips_by_category["mail"] = current_ip
        } else if (ips_by_category["mail"] !~ current_ip) {
            ips_by_category["mail"] = ips_by_category["mail"] "\n" current_ip
        }
    }

    # File transfer services
    if (service ~ /^(ftp|ftps|sftp|tftp)/ || port ~ /^(20|21|69|989|990)$/) {
        if (!("file-transfer" in ips_by_category)) {
            ips_by_category["file-transfer"] = current_ip
        } else if (ips_by_category["file-transfer"] !~ current_ip) {
            ips_by_category["file-transfer"] = ips_by_category["file-transfer"] "\n" current_ip
        }
    }

    # Remote access services
    if (service ~ /^(telnet|ssh|rdp|vnc|ms-wbt-server)/ || port ~ /^(22|23|3389|5900|5901|5902)$/) {
        if (!("remote-access" in ips_by_category)) {
            ips_by_category["remote-access"] = current_ip
        } else if (ips_by_category["remote-access"] !~ current_ip) {
            ips_by_category["remote-access"] = ips_by_category["remote-access"] "\n" current_ip
        }
    }
}

END {
    # Set default output directory if not provided
    if (output_dir == "") {
        output_dir = "services"
    }

    # Create individual service files
    print "Creating service-specific files..." > "/dev/stderr"
    for (service in ips_by_service) {
        # Clean up service name for filename
        filename = service
        gsub(/[^a-zA-Z0-9_-]/, "_", filename)

        outfile = output_dir "/" filename ".txt"
        print ips_by_service[service] > outfile
        close(outfile)
    }

    # Create port-specific files for common ports
    common_ports[21] = "ftp"
    common_ports[22] = "ssh"
    common_ports[23] = "telnet"
    common_ports[25] = "smtp"
    common_ports[53] = "dns"
    common_ports[80] = "http"
    common_ports[110] = "pop3"
    common_ports[135] = "msrpc"
    common_ports[139] = "netbios-ssn"
    common_ports[143] = "imap"
    common_ports[443] = "https"
    common_ports[445] = "smb"
    common_ports[3306] = "mysql"
    common_ports[3389] = "rdp"
    common_ports[5432] = "postgresql"
    common_ports[5900] = "vnc"
    common_ports[8080] = "http-alt"
    common_ports[8443] = "https-alt"

    for (port in common_ports) {
        port_key = "port_" port
        if (port_key in ips_by_port) {
            outfile = output_dir "/port-" port "-" common_ports[port] ".txt"
            print ips_by_port[port_key] > outfile
            close(outfile)
        }
    }

    # Create category files
    print "Creating category files..." > "/dev/stderr"
    for (category in ips_by_category) {
        outfile = output_dir "/" category "-hosts.txt"
        print ips_by_category[category] > outfile
        close(outfile)
    }

    print "Done! Output files created in '" output_dir "/' directory" > "/dev/stderr"
}
