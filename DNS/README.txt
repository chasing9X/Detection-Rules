Successful Zone Transfer to Unauthorized Host



network where
network .protocol == "dns" and microsoft_dnsserver.analytical.description : "AXFR response out" and
event.outcome == "success"
and not destination.ip == "192.168.10.96"
and not destination.ip == "192.168.10.97"
and not destination.ip == "192.168.10.117"


-----------------------------------------------------

Unauthorized Zone Transfer Attempt (External)


network where
network .protocol == "dns" and microsoft_dnsserver.analytical.description : ("AXFR request in" , "IXFR request in")
and not cidrmatch(source.ip, "172.16.0.0/12", "192.168.0.0/16")


-----------------------------------------------------

Multiple subdomains on a single domain (Possible Exfiltration)

Indicators overlap with tunneling: high count of unique subdomains for one external domain

FROM logs-zeek.dns-*,logs-network_traffic.dns-*,logs-microsoft_dnsserver.analytical-* | 
STATS COUNT_DISTINCT(dns.question.name) BY dns.question.registered_domain |
WHERE `COUNT_DISTINCT(dns.question.name)` > 30
AND `dns.question.registered_domain`!="192.in-addr.arpa"
AND `dns.question.registered_domain`!="azure.com"
AND `dns.question.registered_domain`!="microsoft.com"
AND `dns.question.registered_domain`!="kaspersky.com"
AND `dns.question.registered_domain`!="akadns.net"
AND `dns.question.registered_domain`!="172.in-addr.arpa"
AND `dns.question.registered_domain`!="akamaiedge.net"

-----------------------------------------------------

Possible Data Exfill or C2 Tunneling (Long subdomain Queries)

Attackers encode data inside DNS queries/responses, often
using long or high-entropy subdomains or uncommon record types (e.g. TXT, NULL) .
Indicators include unusually long domain names (>50 chars), high frequency of queries to a single
external domain, and use of TXT/NULL DNS records . Detection often combines payload
inspection and traffic analysis (entropy, deep domain levels, unusual query types) 


FROM logs-zeek.dns-*,logs-network_traffic.dns-*,logs-microsoft_dnsserver.analytical-* | 
WHERE LENGTH(dns.question.name) >= 70 |
WHERE NOT dns.question.name LIKE "*google.com" | 
WHERE NOT dns.question.name LIKE "*microsoft.com" | 
WHERE NOT dns.question.name LIKE "*azure.com" |
WHERE NOT dns.question.name LIKE "*office.com" |
WHERE NOT dns.question.name LIKE "*kaspersky.com" |
WHERE NOT dns.question.name LIKE "*airport.ir" | 
WHERE NOT dns.question.name LIKE "*amazonaws.com" |
WHERE NOT dns.question.name LIKE "*mehrabad.ir" | 
WHERE NOT dns.question.name LIKE "*azure.net" |
WHERE NOT dns.question.name LIKE "*akadns.net" | 
WHERE NOT dns.question.name LIKE "*ip6.arpa" 

----------------------------------------------------

DNS Fast Flux Detection

Botnets rapidly rotate the A/AAAA records of a domain across many IPs (singleflux) or both A and NS records (double-flux) . Indicators include a domain resolving to large
numbers of changing IP addresses, short TTL values, and geographically distributed nameservers.


FROM logs-*-*,logs-*,filebeat-*
| WHERE event.category == "network"
  AND network.protocol == "dns"
  AND dns.question.type IN ("A", "AAAA")
  AND dns.question.name IS NOT NULL
  AND dns.answers.data IS NOT NULL
| EVAL ttl_num = TO_LONG(microsoft_dnsserver.analytical.TTL)
| EVAL window = DATE_TRUNC(15 minutes, @timestamp)
| STATS distinct_ips = COUNT_DISTINCT(dns.answers.data),
        queries = COUNT(*),
        min_ttl = MIN(ttl_num),
        max_ttl = MAX(ttl_num)
  BY dns.question.name, window
| WHERE distinct_ips >= 5
  AND queries >= 2
  AND max_ttl <= 300
| SORT distinct_ips DESC, queries DESC