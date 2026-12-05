// Who runs this site and how to reach them. Used by the About page; the footer in index.html repeats these.
// Change them here (and in the footer) if anything changes.
// No personal name on the public site on purpose: the site speaks for itself, and contact is by email.
export const OWNER = {
  role: "A final-year cybersecurity student, interning in SOC operations",
  email: "hello@albux.dev",
  security: "security@albux.dev",
  repo: "https://github.com/sirlordalbatten/fp-cafe",
  policy: "https://github.com/sirlordalbatten/fp-cafe/blob/main/SECURITY.md",   // the readable version of /.well-known/security.txt
};

// Every outside source the site reads, with what it's used for. The About page lists these.
export const SOURCES = [
  ["Cloudflare Radar", "https://radar.cloudflare.com/", "Attack traffic trends for the threat map and email threat share"],
  ["CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "Vulnerabilities known to be exploited in the wild"],
  ["NVD", "https://nvd.nist.gov/", "New CVEs and severity scores"],
  ["FIRST EPSS", "https://www.first.org/epss/", "Probability a CVE gets exploited soon"],
  ["GitHub Advisory Database", "https://github.com/advisories", "Security advisories for AI and open-source packages"],
  ["abuse.ch", "https://abuse.ch/", "Botnet C2 servers and malware samples"],
  ["ransomware.live", "https://www.ransomware.live/", "Ransomware leak-site claim counts (no victim names shown)"],
  ["SANS Internet Storm Center", "https://isc.sans.edu/", "Most-scanned ports and the daily threat level"],
  ["Malpedia", "https://malpedia.caad.fkie.fraunhofer.de/", "Malware family descriptions"],
  ["SigmaHQ", "https://github.com/SigmaHQ/sigma", "Community detection rules"],
  ["Splunk Security Content", "https://github.com/splunk/security_content", "Splunk detections"],
  ["Microsoft Sentinel", "https://github.com/Azure/Azure-Sentinel", "KQL analytics rules"],
  ["Google SecOps detection rules", "https://github.com/chronicle/detection-rules", "YARA-L rules"],
  ["IANA RDAP registries", "https://data.iana.org/rdap/", "WHOIS lookups in the Toolbox, answered by the official registries"],
  ["Cloudflare DNS over HTTPS", "https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/", "DNS and email-security checks in the Toolbox"],
  ["Cert Spotter", "https://sslmate.com/certspotter/", "When the honeypot's decoy certificates appeared in public logs"],
  ["Public news feeds", "#brew", "Security, AI and government headlines, each linked to the original"],
];
