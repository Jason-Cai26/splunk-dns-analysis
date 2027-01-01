# DNS Log Analysis in Splunk

Analysis of 427,935 DNS events from the public MACCDC 2012 sample data ([SecRepo](https://www.secrepo.com)), with a threat-hunting dashboard built in Splunk.

## Setup
- Uploaded the Zeek `dns.log` as tab-delimited data with custom field names (source type `zeek_dns`)
- Set the timestamp field to `ts` (format `%s.%6N`)
- Raised `MAX_DAYS_AGO` to 10951 so Splunk would accept the 2012 timestamps

## Findings
- `10.10.117.210` was the busiest host (75,943 queries). Its top domains were mainly common software and update services, with no clear sign of malicious activity.
- `192.168.202.79` had 4,711 failed lookups across 2,557 unique names. About 95% of those names were reverse lookups, a pattern consistent with scanning or reconnaissance.
- Traffic peaked at 38,315 queries in the 30 minutes starting 14:00 on March 16, 2012 (Splunk display time).

## Limitations
This is competition data, and DNS logs alone don't confirm malicious intent.

## Queries
```
index=main sourcetype="zeek_dns" | top limit=10 src_ip | fields - percent

index=main sourcetype="zeek_dns" src_ip="10.10.117.210" | stats count by query qtype_name rcode_name | sort - count

index=main sourcetype="zeek_dns" rcode_name="NXDOMAIN" | stats count AS failures dc(query) AS unique_domains by src_ip | sort - failures | head 10

index=main sourcetype="zeek_dns" src_ip="192.168.202.79" rcode_name="NXDOMAIN" | eval type=case(like(query,"%.in-addr.arpa") OR like(query,"%.ip6.arpa"),"Reverse lookup", like(query,"%.local"),"Local name", len(query)>50,"Long name", true(),"Other") | stats count AS failures dc(query) AS unique_domains by type | sort - unique_domains

index=main sourcetype="zeek_dns" | timechart span=30m count
```

## Dashboard
![Busiest hosts](Busiest%20Hosts.png)
![Failed lookups by host](Failed%20Lookups%20by%20Host.png)
![Failed lookup types](Failed%20Lookup%20Types%20for%20192.168.202.79.png)
![DNS traffic over time](DNS%20Traffic%20Over%20Time.png)
