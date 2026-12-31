// ============================================================
// DSA USED IN THIS FILE
//   Builds the example network: devices become graph vertices, links become
//   edges, and every record is added to the hash, trie and AVL indexes.
//   SplitMix64 with a fixed seed makes the generated part repeatable.
// ============================================================

/* dataset.c - the deterministic synthetic enterprise ("Northwind Logistics").
 *
 * The core infrastructure is hand-authored so every scenario has a story an
 * evaluator can follow. Workstations are generated with a FIXED-SEED SplitMix64
 * generator, so the network is identical on every run and every machine.
 *
 * IMPORTANT: this network is fictional. CVE ids and CVSS v3.x base scores are
 * real (NVD), but their presence on these devices is simulated. */
#include "sentinel/engine.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

#define DATASET_SEED 0x5E471E1ull /* "SENTINEL" */
#define COUNT(a) ((int)(sizeof(a) / sizeof *(a)))

/* =============================================================== protocols */
const ProtocolInfo k_protocols[] = {
    {"HTTPS", 0.30, "T1190", "Exploit a public-facing or internal web application"},
    {"VPN", 0.30, "T1133", "Use external remote services (VPN) with stolen or forged access"},
    {"RDP", 0.45, "T1021.001", "Remote Desktop with valid or reused credentials"},
    {"SMB", 0.50, "T1021.002", "SMB / Windows admin shares with reused local-admin credentials"},
    {"SSH", 0.40, "T1021.004", "SSH with harvested keys or passwords"},
    {"WinRM", 0.45, "T1021.006", "Windows Remote Management with admin credentials"},
    {"LDAP", 0.25, "T1078.002", "Abuse of domain accounts and directory permissions"},
    {"RPC", 0.35, "T1210", "Exploit a remote service over MS-RPC (e.g. Netlogon)"},
    {"SQL", 0.40, "T1078", "Database login with harvested service-account credentials"},
    {"CRED", 0.75, "T1550.002", "Re-use of cached credential material (pass-the-hash)"},
    {"MGMT", 0.55, "T1072", "Administrative console / management plane control"},
    {"BACKUP", 0.55, "T1072", "Backup agent with privileged access to protected hosts"},
    {"REPL", 0.60, "T1078.002", "Directory replication trust between domain controllers"},
    {"API", 0.35, "T1078.004", "Cloud API with an over-privileged role or token"},
    {"MAIL", 0.20, "T1534", "Internal spear-phishing from a compromised mail system"},
};
const int k_protocol_count = COUNT(k_protocols);

const ProtocolInfo *protocol_info(const char *protocol) {
    for (int i = 0; i < k_protocol_count; ++i)
        if (strcmp(protocol, k_protocols[i].protocol) == 0) return &k_protocols[i];
    return NULL;
}

/* =============================================================== catalogue
 * Real CVEs: CVSS v3.x base scores from NVD (see docs/RESEARCH.md). EPSS values
 * are ILLUSTRATIVE and labelled as such in the UI. */
const VulnDef k_catalogue[] = {
    {"CVE-2021-44228", "Log4Shell", "Apache Log4j 2", 10.0, true, 0.97, "HTTPS", "T1190",
     "JNDI lookup in logged strings allows unauthenticated remote code execution.", false},
    {"CVE-2020-1472", "Zerologon", "Windows Netlogon", 10.0, true, 0.97, "RPC", "T1210",
     "Netlogon cryptographic flaw lets an attacker reset the domain controller account.", false},
    {"CVE-2024-3400", "PAN-OS GlobalProtect injection", "Palo Alto PAN-OS", 10.0, true, 0.96, "HTTPS", "T1190",
     "Command injection in the GlobalProtect gateway allows root code execution.", false},
    {"CVE-2019-0708", "BlueKeep", "Windows Remote Desktop", 9.8, true, 0.97, "RDP", "T1210",
     "Pre-authentication RDP flaw allowing remote code execution on legacy Windows.", false},
    {"CVE-2019-19781", "Citrix ADC path traversal", "Citrix ADC / Gateway", 9.8, true, 0.97, "HTTPS", "T1190",
     "Directory traversal leading to unauthenticated remote code execution.", false},
    {"CVE-2018-13379", "FortiOS SSL-VPN file read", "Fortinet FortiOS", 9.8, true, 0.97, "VPN", "T1133",
     "Path traversal exposes SSL-VPN session files containing plaintext credentials.", false},
    {"CVE-2021-26855", "ProxyLogon", "Microsoft Exchange Server", 9.8, true, 0.97, "HTTPS", "T1190",
     "Server-side request forgery enabling authentication bypass on Exchange.", false},
    {"CVE-2023-34362", "MOVEit Transfer SQLi", "Progress MOVEit Transfer", 9.8, true, 0.95, "HTTPS", "T1190",
     "SQL injection in the web application leading to data theft and code execution.", false},
    {"CVE-2022-26134", "Confluence OGNL injection", "Atlassian Confluence", 9.8, true, 0.97, "HTTPS", "T1190",
     "Unauthenticated OGNL injection allowing remote code execution.", false},
    {"CVE-2022-22965", "Spring4Shell", "Spring Framework", 9.8, true, 0.97, "HTTPS", "T1190",
     "Data-binding flaw allowing remote code execution on JDK 9+ deployments.", false},
    {"CVE-2017-0144", "EternalBlue", "Windows SMBv1", 8.8, true, 0.97, "SMB", "T1210",
     "SMBv1 memory corruption allowing remote code execution.", false},
    {"CVE-2021-34527", "PrintNightmare", "Windows Print Spooler", 8.8, true, 0.97, "SMB", "T1210",
     "Print Spooler flaw allowing remote code execution as SYSTEM.", false},
    {"CVE-2024-6387", "regreSSHion", "OpenSSH server", 8.1, false, 0.40, "SSH", "T1210",
     "Signal-handler race condition in sshd allowing unauthenticated code execution.", false},
    {"CVE-2023-4966", "Citrix Bleed", "Citrix NetScaler", 7.5, true, 0.96, "HTTPS", "T1190",
     "Buffer over-read leaks session tokens, enabling session hijacking.", false},
    /* Configuration weaknesses: severity is analyst-assigned (synthetic). */
    {"SNT-CFG-001", "Cached domain-admin credentials", "Windows endpoint", 8.0, false, 0, "CRED", "T1550.002",
     "A domain administrator logged on interactively; reusable hashes remain in memory.", true},
    {"SNT-CFG-002", "SMB signing not required", "Windows endpoint", 6.5, false, 0, "SMB", "T1557.001",
     "Unsigned SMB allows NTLM relay to this host.", true},
    {"SNT-CFG-003", "Shared local-admin password", "Windows endpoint", 7.2, false, 0, "SMB", "T1078.003",
     "The same local administrator password is reused across workstations (no LAPS).", true},
    {"SNT-CFG-004", "Database default service account", "SQL database", 7.5, false, 0, "SQL", "T1078.001",
     "A default, never-rotated service account can log in to the database.", true},
    {"SNT-CFG-005", "Backup console default credentials", "Backup appliance", 8.6, false, 0, "MGMT", "T1078.001",
     "The backup management console still accepts vendor default credentials.", true},
    {"SNT-CFG-006", "Over-privileged cloud role", "Cloud IAM", 7.7, false, 0, "API", "T1078.004",
     "A workload role grants wildcard storage permissions (s3:*).", true},
    {"SNT-CFG-007", "Outdated endpoint agent", "Windows endpoint", 5.3, false, 0, "LOCAL", "T1562.001",
     "EDR agent is out of support; detections are degraded.", true},
};
const int k_catalogue_size = COUNT(k_catalogue);

/* ================================================================ segments
 * Layout space is 1600 x 980. Zones read left to right from the internet
 * inward, so attack paths visually travel "deeper" into the network. */
const Segment k_segments[] = {
    {"INET", "Internet", "Untrusted public networks", 20, 360, 150, 260, 0},
    {"DMZ", "Perimeter DMZ", "Internet-facing services behind FW-EDGE-01", 200, 40, 300, 560, 1},
    {"CORP", "Corporate LAN", "Staff workstations (VLAN 30)", 200, 630, 640, 330, 2},
    {"FIN", "Finance LAN", "Finance department workstations (VLAN 40)", 870, 630, 340, 330, 2},
    {"SRV", "Server VLAN", "Directory, application and file services (VLAN 20)", 530, 40, 420, 560, 3},
    {"DATA", "Data centre", "Databases and backup (VLAN 10)", 980, 40, 260, 330, 4},
    {"MGMT", "Management", "Admin jump hosts, hypervisors, monitoring", 980, 400, 260, 200, 4},
    {"CLOUD", "Cloud VPC", "Production cloud account (eu-west-1)", 1270, 40, 310, 920, 3},
};
const int k_segment_count = COUNT(k_segments);

const Segment *segment_find(const char *key) {
    for (int i = 0; i < k_segment_count; ++i)
        if (strcmp(key, k_segments[i].key) == 0) return &k_segments[i];
    return NULL;
}

/* ================================================================= devices */
typedef struct {
    const char *id, *name, *hostname, *ip, *type, *segment, *os, *owner, *role;
    int criticality;
    double exposure;
    bool hardened;
} DeviceSpec;

static const DeviceSpec k_infrastructure[] = {
    /* Internet origin (used by Scenario C as the external attacker's starting point) */
    {"INTERNET", "Public internet", "internet", "0.0.0.0", "internet", "INET", "-", "-",
     "Untrusted origin for externally initiated attacks", 1, 1.0, false},

    /* Perimeter / DMZ */
    {"FW-EDGE-01", "Perimeter firewall", "fw-edge01.northwind.net", "203.0.113.1", "firewall", "DMZ",
     "PAN-OS 10.2", "Network Ops", "Internet edge firewall and GlobalProtect gateway", 4, 1.0, false},
    {"VPN-GW-01", "Remote-access VPN", "vpn.northwind.net", "203.0.113.10", "vpn", "DMZ",
     "FortiOS 6.0", "Network Ops", "SSL-VPN for remote staff", 4, 1.0, false},
    {"WEB-PORTAL-01", "Customer portal", "portal.northwind.net", "203.0.113.20", "web", "DMZ",
     "Ubuntu 20.04 / Java 11", "Digital", "Customer self-service web application", 3, 1.0, false},
    {"MAIL-GW-01", "Exchange mail server", "mail.northwind.net", "203.0.113.25", "mail", "DMZ",
     "Windows Server 2016 / Exchange 2016", "IT Services", "Corporate e-mail and OWA", 4, 1.0, false},
    {"MFT-01", "Managed file transfer", "files.northwind.net", "203.0.113.30", "web", "DMZ",
     "Windows Server 2019 / MOVEit", "Operations", "Partner file exchange portal", 3, 1.0, false},
    {"CITRIX-GW-01", "Citrix gateway", "apps.northwind.net", "203.0.113.40", "vpn", "DMZ",
     "NetScaler 13.0", "IT Services", "Published-application gateway for contractors", 3, 1.0, false},

    /* Core network */
    {"RTR-CORE-01", "Core router", "rtr-core01.corp.northwind.local", "10.0.0.1", "router", "MGMT",
     "Cisco IOS XE 17.6", "Network Ops", "Routes between all internal VLANs", 4, 0.3, false},
    {"FW-INT-01", "Internal segmentation firewall", "fw-int01.corp.northwind.local", "10.0.0.2",
     "firewall", "MGMT", "PAN-OS 10.2", "Network Ops", "Filters traffic between internal VLANs", 4, 0.3, false},

    /* Server VLAN */
    {"DC-01", "Primary domain controller", "dc01.corp.northwind.local", "10.20.0.10", "auth", "SRV",
     "Windows Server 2016", "Identity Team", "Active Directory, Kerberos and DNS", 5, 0.4, false},
    {"DC-02", "Secondary domain controller", "dc02.corp.northwind.local", "10.20.0.11", "auth", "SRV",
     "Windows Server 2022", "Identity Team", "Replica Active Directory domain controller", 5, 0.4, true},
    {"APP-ERP-01", "ERP application server", "erp01.corp.northwind.local", "10.20.0.30", "server", "SRV",
     "RHEL 8 / Spring Boot", "Finance Systems", "Order-to-cash and invoicing", 4, 0.4, false},
    {"APP-HR-01", "HR application server", "hr01.corp.northwind.local", "10.20.0.31", "server", "SRV",
     "Windows Server 2019", "People Team", "Payroll and employee records front-end", 4, 0.3, false},
    {"WIKI-01", "Engineering wiki", "wiki.corp.northwind.local", "10.20.0.40", "server", "SRV",
     "Ubuntu 20.04 / Confluence 7.13", "Engineering", "Internal documentation and runbooks", 2, 0.4, false},
    {"FILE-SRV-01", "File server", "fs01.corp.northwind.local", "10.20.0.50", "server", "SRV",
     "Windows Server 2008 R2", "IT Services", "Departmental shares and logon scripts", 3, 0.3, false},
    {"PRINT-SRV-01", "Print server", "print01.corp.northwind.local", "10.20.0.60", "server", "SRV",
     "Windows Server 2016", "IT Services", "Print queues for all offices", 2, 0.3, false},

    /* Data centre */
    {"DB-CUST-01", "Customer database", "db-cust01.corp.northwind.local", "10.10.0.20", "database",
     "DATA", "SQL Server 2017", "Data Platform", "Customer PII and order history (1.2M records)", 5, 0.2, false},
    {"DB-FIN-01", "Finance ledger database", "db-fin01.corp.northwind.local", "10.10.0.21", "database",
     "DATA", "Oracle 19c", "Finance Systems", "General ledger and payment runs", 5, 0.2, false},
    {"BACKUP-01", "Backup server", "backup01.corp.northwind.local", "10.10.0.40", "backup", "DATA",
     "Windows Server 2019 / Veeam", "IT Services", "Nightly backups of all servers", 5, 0.2, false},

    /* Management */
    {"JUMP-01", "Admin jump host", "jump01.corp.northwind.local", "10.5.0.10", "server", "MGMT",
     "Windows Server 2008 R2", "IT Services", "Privileged access workstation for administrators", 4, 0.3, false},
    {"ESX-01", "Virtualisation cluster", "vcenter.corp.northwind.local", "10.5.0.20", "hypervisor", "MGMT",
     "VMware vSphere 7", "IT Services", "Hosts the server and database VMs", 5, 0.2, false},
    {"SIEM-01", "Security monitoring", "siem.corp.northwind.local", "10.5.0.30", "siem", "MGMT",
     "Ubuntu 22.04", "Security Ops", "Log collection and detection", 3, 0.2, true},

    /* Cloud */
    {"CLD-BASTION-01", "Cloud bastion", "bastion.prod.northwind.cloud", "172.31.0.10", "cloud",
     "CLOUD", "Amazon Linux 2023 / OpenSSH 9.6", "Platform Team", "SSH entry point to production VPC",
     3, 0.9, false},
    {"CLD-K8S-01", "Kubernetes cluster", "k8s.prod.northwind.cloud", "172.31.1.20", "cloud", "CLOUD",
     "EKS 1.27", "Platform Team", "Runs customer-facing microservices", 4, 0.5, false},
    {"CLD-S3-ARCHIVE", "Cloud archive bucket", "archive.prod.northwind.cloud", "172.31.2.30", "storage",
     "CLOUD", "S3", "Platform Team", "Off-site copies of backups and exports", 5, 0.3, false},

    /* Named workstations with a role in the story */
    {"WS-HELPDESK-01", "Helpdesk workstation", "ws-hd01.corp.northwind.local", "10.30.1.5",
     "workstation", "CORP", "Windows 10 22H2", "IT Helpdesk", "Used by helpdesk staff for user support",
     2, 0.3, false},
    {"WS-DEV-01", "Developer workstation", "ws-dev01.corp.northwind.local", "10.30.2.10", "workstation",
     "CORP", "Ubuntu 22.04", "Engineering", "Platform engineer laptop with cloud access", 2, 0.3, false},
};

static int add_device(Engine *e, const DeviceSpec *s) {
    return engine_put_device(e, (Device){.id = x_strdup(s->id),
                                         .name = x_strdup(s->name),
                                         .hostname = x_strdup(s->hostname),
                                         .ip = x_strdup(s->ip),
                                         .type = x_strdup(s->type),
                                         .segment = x_strdup(s->segment),
                                         .os = x_strdup(s->os),
                                         .owner = x_strdup(s->owner),
                                         .role = x_strdup(s->role),
                                         .criticality = s->criticality,
                                         .exposure = s->exposure,
                                         .hardened = s->hardened});
}

/* ========================================================= vulnerabilities */
// Uses the hash table to find the catalogue entry, and inserts an open
// weakness into the AVL severity index.
static void attach_vuln(Engine *e, int vid, const char *vuln_id, bool patched) {
    int def = -1;
    chained_find(&e->vuln_index, vuln_id, &def);
    VulnRecord rec = {.id = e->vuln_count, .device = vid, .def = def, .patched = patched, .alive = true};
    ENSURE_ROOM(e->vulns, e->vuln_count, e->vuln_cap);
    e->vulns[e->vuln_count++] = rec;
    iv_push(&e->devices[vid].vulns, rec.id);
    SeverityKey key = severity_key(e, rec.id);
    if (!patched) avl_insert(&e->severity_tree, &key, rec.id);
}

static const struct {
    const char *device, *vuln;
    bool patched;
} k_placements[] = {
    {"FW-EDGE-01", "CVE-2024-3400", false},
    {"VPN-GW-01", "CVE-2018-13379", false},
    {"WEB-PORTAL-01", "CVE-2021-44228", false},
    {"MAIL-GW-01", "CVE-2021-26855", false},
    {"MFT-01", "CVE-2023-34362", false},
    {"CITRIX-GW-01", "CVE-2019-19781", false},
    {"CITRIX-GW-01", "CVE-2023-4966", false},
    {"DC-01", "CVE-2020-1472", false},
    {"DC-01", "CVE-2021-34527", false},
    {"DC-02", "CVE-2020-1472", true}, /* patched replica: shows patched records */
    {"APP-ERP-01", "CVE-2022-22965", false},
    {"WIKI-01", "CVE-2022-26134", false},
    {"FILE-SRV-01", "CVE-2017-0144", false},
    {"FILE-SRV-01", "SNT-CFG-002", false},
    {"PRINT-SRV-01", "CVE-2021-34527", false},
    {"DB-CUST-01", "SNT-CFG-004", false},
    {"DB-FIN-01", "SNT-CFG-004", false},
    {"BACKUP-01", "SNT-CFG-005", false},
    {"JUMP-01", "CVE-2019-0708", false},
    {"CLD-BASTION-01", "CVE-2024-6387", false},
    {"CLD-K8S-01", "SNT-CFG-006", false},
    {"WS-HELPDESK-01", "SNT-CFG-001", false},
    {"WS-HELPDESK-01", "SNT-CFG-003", false},
    {"WS-DEV-01", "SNT-CFG-007", false},
};

/* =============================================================== connections
 * Directed: "an attacker could move from -> to". technique "" and base_p 0 mean
 * the protocol's defaults. Declaration order matters: it fixes the neighbour
 * order of every adjacency list, and so the BFS and DFS visit order. */
typedef struct {
    const char *from, *to, *protocol, *technique;
    double base_p;
} Link;

static int link_ids(Engine *e, const char *from, const char *to, const char *protocol) {
    return engine_connect(e, engine_resolve(e, from), engine_resolve(e, to), protocol, "", 0);
}

static void link_all(Engine *e, const Link *links, int n) {
    for (int i = 0; i < n; ++i)
        engine_connect(e, engine_resolve(e, links[i].from), engine_resolve(e, links[i].to), links[i].protocol,
                       links[i].technique, links[i].base_p);
}

static const Link k_perimeter_links[] = {
    /* Internet ingress */
    {"INTERNET", "WEB-PORTAL-01", "HTTPS", "", 0},
    {"INTERNET", "VPN-GW-01", "VPN", "", 0},
    {"INTERNET", "MAIL-GW-01", "HTTPS", "", 0},
    {"INTERNET", "MFT-01", "HTTPS", "", 0},
    {"INTERNET", "CITRIX-GW-01", "HTTPS", "", 0},
    {"INTERNET", "FW-EDGE-01", "HTTPS", "", 0},
    {"INTERNET", "CLD-BASTION-01", "SSH", "T1133", 0},
    /* Perimeter devices onward */
    {"FW-EDGE-01", "RTR-CORE-01", "MGMT", "", 0},
    {"FW-EDGE-01", "FW-INT-01", "MGMT", "", 0},
    {"VPN-GW-01", "WS-HELPDESK-01", "RDP", "", 0},
    {"VPN-GW-01", "APP-ERP-01", "HTTPS", "", 0},
    {"VPN-GW-01", "JUMP-01", "RDP", "", 0},
    {"WEB-PORTAL-01", "APP-ERP-01", "HTTPS", "", 0},
    {"WEB-PORTAL-01", "DB-CUST-01", "SQL", "", 0},
    {"MAIL-GW-01", "DC-01", "LDAP", "T1078.002", 0.55}, /* Exchange holds broad AD rights */
    {"MFT-01", "DB-CUST-01", "SQL", "", 0},
    {"MFT-01", "FILE-SRV-01", "SMB", "", 0},
    {"CITRIX-GW-01", "APP-HR-01", "RDP", "", 0},
    {"CITRIX-GW-01", "JUMP-01", "RDP", "", 0},
    /* Network core */
    {"RTR-CORE-01", "FW-INT-01", "MGMT", "", 0},
    {"FW-INT-01", "RTR-CORE-01", "MGMT", "", 0},
    {"RTR-CORE-01", "SIEM-01", "SSH", "", 0},
    /* Mail delivers to a few users (internal phishing) */
    {"MAIL-GW-01", "WS-FIN-01", "MAIL", "", 0},
    {"MAIL-GW-01", "WS-HELPDESK-01", "MAIL", "", 0},
};

static const Link k_helpdesk_links[] = {
    {"WS-HELPDESK-01", "DC-01", "CRED", "", 0}, /* cached domain-admin hashes */
    {"WS-HELPDESK-01", "JUMP-01", "RDP", "", 0},
    {"WS-HELPDESK-01", "FILE-SRV-01", "SMB", "", 0},
};

static const Link k_developer_links[] = {
    {"WS-DEV-01", "CLD-BASTION-01", "SSH", "", 0},
    {"WS-DEV-01", "CLD-K8S-01", "API", "", 0},
    {"WS-DEV-01", "WIKI-01", "HTTPS", "", 0},
    {"WS-DEV-01", "DC-01", "LDAP", "", 0},
};

static const Link k_server_links[] = {
    {"WS-FIN-01", "WS-HELPDESK-01", "RDP", "", 0}, /* remote-assist session left enabled */
    /* Servers */
    {"FILE-SRV-01", "BACKUP-01", "BACKUP", "", 0},
    {"FILE-SRV-01", "DC-01", "SMB", "", 0},
    {"PRINT-SRV-01", "DC-01", "SMB", "T1187", 0.45}, /* spooler-coerced authentication */
    {"WIKI-01", "APP-ERP-01", "CRED", "T1552.001", 0.6}, /* credentials pasted into runbooks */
    {"WIKI-01", "JUMP-01", "CRED", "T1552.001", 0.5},
    {"APP-ERP-01", "DB-FIN-01", "SQL", "", 0},
    {"APP-ERP-01", "DB-CUST-01", "SQL", "", 0},
    {"APP-HR-01", "DC-01", "RPC", "", 0}, /* server VLAN may reach Netlogon RPC */
    {"APP-HR-01", "DB-CUST-01", "SQL", "", 0},
    /* Domain controllers: domain admin = control of every domain-joined host */
    {"DC-01", "DC-02", "REPL", "", 0},
    {"DC-02", "DC-01", "REPL", "", 0},
    {"DC-01", "FILE-SRV-01", "WinRM", "", 0},
    {"DC-01", "APP-ERP-01", "WinRM", "", 0},
    {"DC-01", "APP-HR-01", "WinRM", "", 0},
    {"DC-01", "BACKUP-01", "WinRM", "", 0},
    {"DC-01", "JUMP-01", "RDP", "", 0},
    {"DC-01", "DB-FIN-01", "WinRM", "", 0},
    {"DC-01", "DB-CUST-01", "WinRM", "", 0},
    {"DC-01", "ESX-01", "MGMT", "T1078.002", 0}, /* vCenter trusts AD admins */
    {"DC-01", "SIEM-01", "WinRM", "", 0},
    /* Management plane */
    {"JUMP-01", "DC-01", "RPC", "", 0},
    {"JUMP-01", "ESX-01", "MGMT", "", 0},
    {"JUMP-01", "RTR-CORE-01", "SSH", "", 0},
    {"JUMP-01", "FW-INT-01", "SSH", "", 0},
    {"JUMP-01", "BACKUP-01", "MGMT", "", 0},
    {"JUMP-01", "SIEM-01", "HTTPS", "", 0},
    {"ESX-01", "DB-CUST-01", "MGMT", "", 0},
    {"ESX-01", "DB-FIN-01", "MGMT", "", 0},
    {"ESX-01", "APP-ERP-01", "MGMT", "", 0},
    {"ESX-01", "DC-01", "MGMT", "", 0},
    /* Backup: backup operators can restore any protected system */
    {"BACKUP-01", "DB-FIN-01", "BACKUP", "", 0},
    {"BACKUP-01", "DB-CUST-01", "BACKUP", "", 0},
    {"BACKUP-01", "DC-01", "BACKUP", "T1003.003", 0}, /* NTDS.dit restore */
    {"BACKUP-01", "CLD-S3-ARCHIVE", "API", "", 0},
    /* Cloud */
    {"CLD-BASTION-01", "CLD-K8S-01", "SSH", "", 0},
    {"CLD-K8S-01", "CLD-S3-ARCHIVE", "API", "", 0},
    {"CLD-K8S-01", "APP-ERP-01", "HTTPS", "", 0},
};

/* A lateral SMB hop to a peer in the same group, if there is not one already. */
static void link_peer(Engine *e, const IntVec *group, int i, int offset) {
    int from = group->data[i], peer = group->data[(i + offset) % group->len];
    if (peer != from && !engine_connection(e, from, peer)) engine_connect(e, from, peer, "SMB", "", 0);
}

/* Deterministic grid layout inside each segment zone. */
static void layout_devices(Engine *e) {
    for (int k = 0; k < k_segment_count; ++k) {
        const Segment *s = &k_segments[k];
        IntVec members = {0};
        for (int v = 0; v < e->device_count; ++v)
            if (strcmp(e->devices[v].segment, s->key) == 0) iv_push(&members, v);
        int n = members.len, cols = 1;
        double aspect = s->w / s->h;
        while (cols * (int)ceil(cols / aspect) < n) ++cols;
        if (cols > n) cols = n;
        int rows = cols ? (n + cols - 1) / cols : 0;
        for (int i = 0; i < n; ++i) {
            double cw = s->w / cols, ch = s->h / rows;
            int r = i / cols, c = i % cols;
            /* Stagger odd rows a little so straight edges do not overlap nodes. */
            double stagger = (r % 2 == 1 && cols > 1) ? cw * 0.25 : 0;
            Device *d = &e->devices[members.data[i]];
            d->x = s->x + cw * (c + 0.5) + stagger * ((c % 2) ? -1 : 1) * 0.5;
            d->y = s->y + 28 + (ch - 28 / (double)rows) * (r + 0.5);
        }
        iv_free(&members);
    }
}

// Builds the whole graph: vertices first, then weaknesses, then edges.
void engine_build_enterprise(Engine *e) {
    for (int i = 0; i < k_catalogue_size; ++i) {
        chained_insert(&e->vuln_index, k_catalogue[i].id, i);
        engine_add_search(e, "vuln", k_catalogue[i].id, -1, i);
        engine_add_search(e, "vuln", k_catalogue[i].name, -1, i);
    }
    for (int i = 0; i < COUNT(k_infrastructure); ++i) add_device(e, &k_infrastructure[i]);

    /* ---- generated workstations (fixed seed) */
    static const char *const corp_owners[] = {"Sales", "Marketing", "Operations", "Logistics", "Customer Care", "Legal"};
    static const char *const os_pool[] = {"Windows 10 22H2", "Windows 11 23H2", "Windows 10 21H2"};
    static const char legacy_os[] = "Windows 7 SP1";
    SplitMix64 rng = {DATASET_SEED};
    IntVec corp = {0}, fin = {0};
    char id[32], host[64], ip[32], name[64];
    for (int i = 1; i <= 12; ++i) {
        snprintf(id, sizeof id, "WS-CORP-%02d", i);
        snprintf(host, sizeof host, "ws-corp%02d.corp.northwind.local", i);
        snprintf(ip, sizeof ip, "10.30.0.%d", 20 + i);
        int os = rng_range(&rng, 0, 9); /* ~10% legacy Windows 7 */
        const char *owner = corp_owners[rng_range(&rng, 0, 5)];
        snprintf(name, sizeof name, "%s workstation", owner);
        iv_push(&corp, add_device(e, &(DeviceSpec){id, name, host, ip, "workstation", "CORP",
                                                   os == 9 ? legacy_os : os_pool[os % 3], owner, "Staff endpoint", 1, 0.3,
                                                   false}));
    }
    for (int i = 1; i <= 6; ++i) {
        snprintf(id, sizeof id, "WS-FIN-%02d", i);
        snprintf(host, sizeof host, "ws-fin%02d.corp.northwind.local", i);
        snprintf(ip, sizeof ip, "10.40.0.%d", 10 + i);
        const char *role = i == 1 ? "Accounts-payable clerk endpoint (phishing target)" : "Finance analyst endpoint";
        iv_push(&fin, add_device(e, &(DeviceSpec){id, "Finance workstation", host, ip, "workstation", "FIN",
                                                  os_pool[rng_range(&rng, 0, 2)], "Finance", role, 2, 0.3, false}));
    }

    /* ---- vulnerabilities: named infrastructure, then seeded weaknesses */
    for (int i = 0; i < COUNT(k_placements); ++i)
        attach_vuln(e, engine_resolve(e, k_placements[i].device), k_placements[i].vuln, k_placements[i].patched);
    for (int i = 0; i < corp.len; ++i) {
        int v = corp.data[i];
        if (rng_unit(&rng) < 0.55) attach_vuln(e, v, "SNT-CFG-003", false);
        if (rng_unit(&rng) < 0.35) attach_vuln(e, v, "SNT-CFG-002", false);
        if (rng_unit(&rng) < 0.25) attach_vuln(e, v, "SNT-CFG-007", false);
        if (strcmp(e->devices[v].os, legacy_os) == 0) attach_vuln(e, v, "CVE-2019-0708", false);
    }
    for (int i = 0; i < fin.len; ++i) {
        if (rng_unit(&rng) < 0.5) attach_vuln(e, fin.data[i], "SNT-CFG-003", false);
        if (rng_unit(&rng) < 0.4) attach_vuln(e, fin.data[i], "SNT-CFG-002", false);
    }

    /* ---- connections */
    link_all(e, k_perimeter_links, COUNT(k_perimeter_links));
    for (int i = 0; i < corp.len; ++i) {
        const char *ws = e->devices[corp.data[i]].id;
        link_ids(e, ws, "FILE-SRV-01", "SMB");
        link_ids(e, ws, "PRINT-SRV-01", "SMB");
        link_ids(e, ws, "DC-01", "LDAP");
        if (i % 3 == 0) link_ids(e, ws, "WIKI-01", "HTTPS");
        link_peer(e, &corp, i, 1 + rng_range(&rng, 0, 3));
    }
    link_all(e, k_helpdesk_links, COUNT(k_helpdesk_links));
    for (int i = 0; i < 4; ++i) link_ids(e, "WS-HELPDESK-01", e->devices[corp.data[i * 3]].id, "RDP");
    link_all(e, k_developer_links, COUNT(k_developer_links));
    for (int i = 0; i < fin.len; ++i) {
        const char *ws = e->devices[fin.data[i]].id;
        link_ids(e, ws, "APP-ERP-01", "HTTPS");
        link_ids(e, ws, "FILE-SRV-01", "SMB");
        link_ids(e, ws, "DC-01", "LDAP");
        if (i < 3) link_ids(e, ws, "DB-FIN-01", "SQL"); /* analysts with direct ledger access */
        link_peer(e, &fin, i, 1 + rng_range(&rng, 0, 1));
    }
    link_all(e, k_server_links, COUNT(k_server_links));
    iv_free(&corp);
    iv_free(&fin);

    engine_recompute_edges(e);
    layout_devices(e);
}

/* =============================================================== scenarios */
typedef struct {
    const char *id, *title, *summary, *start, *question, *expected;
    const char *steps[4];
} Scenario;

static const Scenario k_scenarios[] = {
    {"A", "Compromised finance workstation",
     "A finance clerk opened a malicious invoice. Their workstation WS-FIN-01 is treated as compromised.", "WS-FIN-01",
     "How far could an attacker move laterally, and which crown-jewel assets are exposed?",
     "The legacy file server (EternalBlue) is the easiest pivot; PrintNightmare then exposes DC-01, and "
     "domain control puts both databases, the backup server and the hypervisor within reach.",
     {"Load scenario: WS-FIN-01 is marked as compromised (simulated phishing).",
      "Run the investigation: hash lookup, BFS blast radius, DFS path census, Dijkstra paths.",
      "Follow the most probable path to the domain controller and the finance ledger.",
      "Open the investigation queue to watch the min-heap extract targets in priority order."}},
    {"B", "Exposed customer database",
     "DB-CUST-01 holds 1.2M customer records and accepts a default service account. Who can reach it?", "DB-CUST-01",
     "Which systems could reach the customer database, and through which entry points?",
     "The customer portal (Log4Shell) reaches it in one SQL hop; the MOVEit transfer server and many "
     "internal systems also have routes.",
     {"Load scenario: focus asset DB-CUST-01 (customer PII).",
      "Reverse reachability: BFS on the transposed graph lists every device that can reach it.",
      "Inspect internet-facing entry points and the cheapest route from each.",
      "Compare shortest, most probable and highest-exposure paths from the internet."}},
    {"C", "Security intervention",
     "An external attacker targets the perimeter. Measure exposure, then apply fixes and quantify the reduction.",
     "INTERNET", "Which fixes reduce exposure most, and by how much?",
     "Patching and segmentation cut the number of attack paths to crown jewels and raise the cheapest path cost.",
     {"Load scenario: the public internet is the attacker origin.",
      "Investigate to capture the baseline blast radius.",
      "Apply the recommended interventions: patch ProxyLogon and Log4Shell, "
      "block SMB from CORP to SRV, and isolate JUMP-01.",
      "Compare before/after: reachable devices, exposed crown jewels and path counts drop."}},
};

Json *cmd_scenarios(Engine *e, const Json *a) {
    (void)e;
    (void)a;
    Json *list = json_array();
    for (int i = 0; i < COUNT(k_scenarios); ++i) {
        const Scenario *s = &k_scenarios[i];
        Json *steps = json_array();
        for (int k = 0; k < COUNT(s->steps); ++k) json_push(steps, json_str(s->steps[k]));
        Json *j = json_object();
        json_set_str(j, "id", s->id);
        json_set_str(j, "title", s->title);
        json_set_str(j, "summary", s->summary);
        json_set_str(j, "start", s->start);
        json_set_str(j, "question", s->question);
        json_set_str(j, "expected", s->expected);
        json_set(j, "steps", steps);
        json_push(list, j);
    }
    return list;
}

Json *cmd_load_scenario(Engine *e, const Json *a) {
    static const char *const ids[] = {"A", "B", "C", "BLANK"};
    const char *wanted = json_get_str(a, "id", "A"), *id = NULL;
    for (int i = 0; i < COUNT(ids); ++i)
        if (strcmp(ids[i], wanted) == 0) id = ids[i];
    if (!id) return engine_fail(e, "unknown scenario '%s' (expected A, B or C)", wanted);
    engine_reset(e);
    engine_build_enterprise(e);
    e->scenario = id;
    engine_record(e, "scenario", x_strf("Scenario %s loaded", id),
                  x_strf("Synthetic enterprise network built from fixed seed 0x5E471E1: %d devices, %d connections.",
                         e->graph.vertices, e->graph.edges),
                  NULL);
    engine_refresh_risk(e, NULL); /* baseline risk index before any compromise */
    if (*id == 'A') engine_mark_compromised(e, engine_resolve(e, "WS-FIN-01"), true);
    if (*id == 'C') engine_mark_compromised(e, engine_resolve(e, "INTERNET"), true);
    engine_set_baseline(e);
    Json *r = json_object();
    json_set_str(r, "scenario", id);
    json_set_num(r, "devices", e->graph.vertices);
    json_set_num(r, "connections", e->graph.edges);
    return r;
}
