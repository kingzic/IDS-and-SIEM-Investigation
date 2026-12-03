# IDS Deployment, SIEM Integration and Incident Log Investigation.
Investigating IDS and SIEM alerts to identify suspicious network activity, analyse security events and assess potential threats.

---

## 1. Objectives

- Deploy a network Intrusion Detection System (IDS) in a laboratory environment and confirm that it is actively monitoring network traffic.
- Integrate the IDS with Wazuh SIEM so that detection events are forwarded, parsed and classified centrally.
- Develop custom detection rules covering reconnaissance, authentication attempts, suspicious network traffic and web application attacks.
- Generate controlled test scenarios to validate the detection capabilities of the IDS.
- Investigate the resulting logs in Wazuh and confirm successful end-to-end alert generation.
- Map detected activity to the MITRE ATT&CK framework.
- Document security observations, recommendations, detection limitations and challenges encountered during the exercise.

---

## 2. Lab Overview

Snort was deployed as the network IDS on an Ubuntu host, which also runs the Wazuh manager and reports to itself as a local Wazuh agent.

Snort monitors network traffic and writes generated alerts to its local alert log. Wazuh collects these alerts, decodes their contents and classifies them centrally under the `ids` rule group.

A Kali Linux host was used to generate controlled test traffic against the sensor and associated laboratory target services.

### 2.1 Lab Environment

| Component | Description |
| --- | --- |
| Network IDS | Snort |
| SIEM | Wazuh |
| IDS Sensor | Ubuntu |
| Wazuh Manager | Ubuntu |
| Wazuh Agent ID | 000 |
| Attacker Machine | Kali Linux |
| Target Services | SSH, FTP and HTTP |
| Investigation Interface | Wazuh Discover |
| Snort Decoder | snort |
| Wazuh Rule Group | ids |

Internal IP addresses and machine-specific network identifiers have been masked for publication.

### 2.2 IDS and SIEM Architecture

```text
Kali Linux
    |
    | Controlled test traffic
    v
Target Services
    |
    | Network traffic monitoring
    v
Snort IDS
    |
    | Alert generation
    v
/var/log/snort/alert
    |
    | Log collection and decoding
    v
Wazuh Manager
    |
    | Event classification and indexing
    v
Wazuh Dashboard / Discover
    |
    v
SOC Investigation
```

### 2.3 Relevant Configuration and Log Files

| File Path | Purpose |
| --- | --- |
| `/etc/snort/snort.conf` | Main Snort configuration file |
| `/etc/snort/rules/local.rules` | Custom Snort detection rules |
| `/var/log/snort/alert` | Raw Snort alert log |
| `/var/ossec/logs/alerts/alerts.json` | Wazuh-generated security alerts |

### 2.4 Deployment Verification

The deployment was verified by checking the Snort process, confirming the existence of its alert log and inspecting generated security events.

```bash
sudo pgrep -a snort
```

```bash
sudo ls -l /var/log/snort/alert
```

```bash
sudo tail -n 20 /var/log/snort/alert
```

Wazuh-side ingestion was subsequently checked using:

```bash
sudo tail -n 20 /var/ossec/logs/alerts/alerts.json
```

These checks established that Snort was running, generating alerts and forwarding detection events into the Wazuh monitoring pipeline.

---

## 3. Detection Engineering

Custom Snort rules were added to:

```text
/etc/snort/rules/local.rules
```

The rules were developed to detect the planned laboratory scenarios alongside Snort's existing default and community rules.

Each custom rule was validated using Snort's configuration test mode before being used during the exercise.

### 3.1 Custom Detection Rules

| Snort SID | Rule Description | Type | Classification |
| --- | --- | --- | --- |
| 1:100001 | ICMP Ping Detected | Custom | Informational, Priority 0 |
| 1:100002 | SSH Authentication Attempt Detected | Custom | Informational, Priority 0 |
| 1:100003 | FTP Authentication Attempt Detected on MS2 | Custom | Informational, Priority 0 |
| 1:100004 | LAB POSSIBLE TCP SYN SCAN DETECTED | Custom | Informational, Priority 0 |
| 1:100005 | LAB HIGH RATE TCP SYN TRAFFIC DETECTED | Custom | Informational, Priority 0 |
| 1:1000006 | LAB SQL injection attempt - UNION SELECT | Custom | Web Application Attack, Priority 1 |
| 1:1917:6 | SCAN UPnP service discover attempt | Default/Community | Detection of a Network Scan, Priority 3 |
| 1:1384:8 | MISC UPnP malformed advertisement | Default/Community | Misc Attack, Priority 2 |

### 3.2 Rule Configuration Validation

The custom rule configuration was tested before deployment.

```bash
sudo snort -T -c /etc/snort/snort.conf
```

The configuration test returned:

```text
Snort successfully validated the configuration!
```

This confirmed that Snort accepted the configuration and could load the detection rules without syntax errors.

---

## 4. Generating the Test Traffic

All test traffic was generated within the authorised laboratory environment using the Kali Linux host.

The exercise combined network reconnaissance, authentication attempts, repeated connection activity and a simulated web application attack.

### 4.1 Network Reconnaissance

Nmap was used to conduct a controlled TCP SYN scan against the laboratory target.

The scan covered ports 1 to 100 and identified the following open services:

| Port | Protocol | Service |
| --- | --- | --- |
| 22 | TCP | SSH |
| 80 | TCP | HTTP |

The reconnaissance activity also identified the target's virtual network interface vendor.

Additional host-discovery activity was conducted against a second laboratory target.

The network-discovery activity contributed to the generation of custom network scanning alerts and incidental default UPnP-related detections.

### 4.2 ICMP Traffic

ICMP traffic was generated as part of the host-discovery and network connectivity exercise.

The objective was to confirm that Snort could identify ICMP-related network activity and forward the associated detection events into Wazuh.

### 4.3 SSH Authentication Attempts

Controlled SSH connection and authentication attempts were generated against the laboratory target.

The objective was to validate the custom SSH detection signature and establish whether the resulting traffic could be identified centrally within Wazuh.

### 4.4 FTP Authentication Attempts

FTP-related authentication traffic was generated against the laboratory target.

The objective was to validate Snort's ability to detect traffic associated with FTP authentication activity on TCP port 21.

### 4.5 High-Rate TCP SYN Traffic

Repeated TCP SYN traffic was generated against the target's HTTP service.

This scenario was designed to validate the custom detection rule for high-rate TCP connection activity.

The exercise was conducted at laboratory scale and was not intended to cause an actual denial of service.

### 4.6 SQL Injection Attempt

A controlled HTTP request containing a UNION SELECT SQL injection pattern was submitted against the laboratory web application endpoint:

```text
/products.php
```

The purpose was to validate signature-based detection of a recognisable SQL injection pattern in HTTP traffic.

The SQL injection signature successfully generated an alert classified as a Web Application Attack.

Successful signature detection does not establish that the target application was vulnerable or that database information was extracted.

---

## 5. Investigating Each Scenario in Wazuh

Each custom Snort rule was investigated in Wazuh Discover using its unique signature identifier, stored in the `data.id` field.

The structured event fields were cross-checked against the original Snort alert contained in the `full_log` field.

The timestamps established that the SSH, FTP, SYN scan and SQL injection scenarios were detected within the same one-second window during the 12-13 November test run.

This indicated that these scenarios were exercised together during a consolidated test pass rather than as entirely separate investigations.

### 5.1 Relevant Investigation Fields

| Field | Investigative Purpose |
| --- | --- |
| `agent.id` | Identifies the Wazuh agent |
| `agent.name` | Identifies the reporting IDS sensor |
| `data.id` | Identifies the original Snort signature |
| `data.srcip` | Identifies the source IP address |
| `data.dstip` | Identifies the destination IP address |
| `decoder.name` | Identifies the event decoder |
| `full_log` | Contains the original Snort alert |
| `location` | Identifies the monitored log file |
| `predecoder.timestamp` | Records the original log timestamp |
| `rule.id` | Identifies the Wazuh classification rule |
| `rule.description` | Describes the Wazuh security event |
| `rule.level` | Identifies the Wazuh severity level |
| `rule.firedtimes` | Records Wazuh rule firing metadata |
| `rule.groups` | Identifies the security event category |

### 5.2 ICMP Ping Detection

The custom ICMP signature was successfully detected and ingested by Wazuh.

| Attribute | Value |
| --- | --- |
| Snort SID | 100001 |
| Wazuh Rule ID | 20101 |
| Description | ICMP Ping Detected |
| Protocol | IPv6 ICMP |
| Address Type | IPv6 link-local |
| Snort Priority | 0 |
| Observed Wazuh Firedtimes | 231 |
| Detection Status | Confirmed |

Wazuh Discover query:

```text
data.id:"1:100001:1"
```

The captured event confirmed visibility of ICMP-related traffic between IPv6 link-local addresses.

This detection provides useful context during host-discovery investigations, although ordinary ICMP traffic is not inherently malicious.

### 5.3 SSH Authentication Attempt Detection

The custom SSH signature successfully generated alerts that were forwarded into Wazuh.

| Attribute | Value |
| --- | --- |
| Snort SID | 100002 |
| Wazuh Rule ID | 20101 |
| Description | SSH Authentication Attempt Detected |
| Protocol | TCP |
| Destination Port | 22 |
| Snort Priority | 0 |
| Wazuh Severity | 6 |
| Observed Wazuh Firedtimes | 66 |
| Detection Status | Confirmed |

Wazuh Discover query:

```text
data.id:"1:100002:1"
```

The detection established visibility of traffic associated with SSH authentication attempts.

However, the signature alone does not confirm whether authentication succeeded, whether a valid credential was used or whether an account was compromised.

Host-side authentication logs would be required to establish the outcome.

### 5.4 FTP Authentication Attempt Detection

The custom FTP signature successfully generated alerts associated with FTP authentication activity.

| Attribute | Value |
| --- | --- |
| Snort SID | 100003 |
| Wazuh Rule ID | 20101 |
| Description | FTP Authentication Attempt Detected on MS2 |
| Protocol | TCP |
| Destination Port | 21 |
| Snort Priority | 0 |
| Wazuh Severity | 6 |
| Observed Wazuh Firedtimes | 65 |
| Detection Status | Confirmed |

Wazuh Discover query:

```text
data.id:"1:100003:1"
```

The event confirmed that the IDS and SIEM pipeline could identify traffic associated with FTP authentication activity.

As with SSH, successful authentication was not established by the network signature alone.

### 5.5 TCP SYN Scan Detection

The custom SYN scan signature was successfully observed within Wazuh.

| Attribute | Value |
| --- | --- |
| Snort SID | 100004 |
| Description | LAB POSSIBLE TCP SYN SCAN DETECTED |
| Protocol | TCP |
| Destination Ports | Multiple |
| Snort Priority | 0 |
| Observed Wazuh Firedtimes | 140 |
| Detection Status | Confirmed |

Wazuh Discover query:

```text
data.id:"1:100004:1"
```

The destination port varied across individual alerts, consistent with the controlled Nmap SYN scan touching multiple ports.

This scenario demonstrates the potential use of IDS signatures to identify network reconnaissance and service-discovery activity.

### 5.6 High-Rate TCP SYN Traffic Detection

Repeated TCP SYN traffic successfully triggered the corresponding custom Snort signature.

| Attribute | Value |
| --- | --- |
| Snort SID | 100005 |
| Wazuh Rule ID | 20101 |
| Description | LAB HIGH RATE TCP SYN TRAFFIC DETECTED |
| Protocol | TCP |
| Destination Port | 80 |
| Snort Priority | 0 |
| Observed Wazuh Firedtimes | 623 |
| Detection Status | Confirmed |

Wazuh Discover query:

```text
data.id:"1:100005:1"
```

This scenario recorded the highest observed `rule.firedtimes` value among the custom detection evidence.

The result is consistent with repeated connection activity.

However, the observed metadata does not independently establish the exact number of packets associated with this Snort signature or prove that a denial of service occurred.

### 5.7 SQL Injection Detection

The custom SQL injection signature successfully detected the controlled web application attack pattern.

| Attribute | Value |
| --- | --- |
| Snort SID | 1000006 |
| Wazuh Rule ID | 20101 |
| Description | LAB SQL injection attempt - UNION SELECT |
| Protocol | TCP/HTTP |
| Destination Port | 80 |
| Snort Classification | Web Application Attack |
| Snort Priority | 1 |
| Wazuh Severity | 6 |
| Observed Wazuh Firedtimes | 143 |
| Detection Status | Confirmed |

Wazuh Discover query:

```text
data.id:"1:1000006:1"
```

The event established that Snort recognised the SQL injection signature and that Wazuh successfully collected and classified the resulting alert.

This was the only custom scenario assigned a Snort priority other than Priority 0.

The detection confirms observation of an attempted SQL injection pattern, not successful exploitation.

### 5.8 Default UPnP Detection

Default Snort signatures also generated alerts during the controlled exercise.

| Attribute | Value |
| --- | --- |
| Snort SID | 1:1384:8 |
| Description | MISC UPnP malformed advertisement |
| Protocol | UDP |
| Destination | SSDP Multicast |
| Destination Port | 1900 |
| Classification | Misc Attack |
| Snort Priority | 2 |
| Detection Status | Confirmed |

Wazuh Discover query:

```text
data.id:"1:1384:8"
```

An additional default signature was also observed:

| Attribute | Value |
| --- | --- |
| Snort SID | 1:1917:6 |
| Description | SCAN UPnP service discover attempt |
| Classification | Detection of a Network Scan |
| Snort Priority | 3 |

These detections occurred incidentally during the host-discovery activity rather than as independently targeted attack scenarios.

### 5.9 Detection Results Summary

| Scenario | Snort SID | Observed Wazuh Firedtimes | Status |
| --- | --- | ---: | --- |
| ICMP Ping | 100001 | 231 | Confirmed |
| SSH Authentication Attempt | 100002 | 66 | Confirmed |
| FTP Authentication Attempt | 100003 | 65 | Confirmed |
| TCP SYN Scan | 100004 | 140 | Confirmed |
| High-Rate TCP SYN Traffic | 100005 | 623 | Confirmed |
| SQL Injection Attempt | 1000006 | 143 | Confirmed |
| UPnP Service Discovery | 1917 | Not specified | Confirmed |
| UPnP Malformed Advertisement | 1384 | Not specified | Confirmed |

All six custom detection scenarios were successfully observed in Wazuh.

The `rule.firedtimes` values are reported as observed Wazuh metadata and should not be interpreted as independent per-signature event totals without further verification.

---

## 6. SIEM-Side Aggregate View

Beyond individual detection scenarios, the Wazuh dashboard confirmed that the IDS-to-SIEM monitoring pipeline was actively collecting and classifying events.

The aggregate event view also demonstrated Wazuh's ability to generate additional alerts when a previously unseen IDS signature was detected.

### 6.1 Overall IDS Event Ingestion

The Wazuh Events dashboard recorded:

| Metric | Result |
| --- | --- |
| Monitoring Window | 24 hours |
| Total IDS Events | 17,920 |
| Source-Specific Query Hits | 90 |
| IDS Decoder | snort |
| Wazuh Rule Group | ids |
| Custom Detection Scenarios Validated | 6 |

The dashboard showed increases in IDS activity corresponding to the controlled test windows.

The 17,920 IDS events represent the aggregate dashboard count. They should not all be interpreted as confirmed malicious events.

### 6.2 Consolidated Source Investigation

A consolidated Wazuh Discover query was used to investigate Snort events associated with the Kali Linux source address.

```text
decoder.name:snort AND data.srcip:"<LAB_SOURCE_IP>"
```

This query returned 90 matching events.

The query allowed related IDS activity from the same laboratory source to be reviewed within a single investigation.

The 90 search results and the individual `rule.firedtimes` values represent different measurements and cannot be directly equated.

### 6.3 Wazuh IDS Classification Rules

Two Wazuh IDS classification rules were identified during the investigation.

| Wazuh Rule ID | Description | Purpose |
| --- | --- | --- |
| 20100 | First time this IDS alert is generated | Identifies the first observation of an IDS alert signature |
| 20101 | IDS event | Classifies an incoming IDS event |

Wazuh Discover queries:

```text
rule.id:20100
```

```text
rule.id:20101
```

Combined investigation query:

```text
rule.id:(20100 OR 20101)
```

Rule 20100 was observed alongside rule 20101 when the high-rate TCP traffic signature was first identified.

This confirmed that Wazuh was able to perform additional event classification on top of Snort's signature-based detections.

### 6.4 End-to-End Detection Validation

The completed exercise established the following monitoring capabilities:

- Network traffic monitoring through Snort.
- Custom signature-based detection.
- Local IDS alert generation.
- Wazuh log collection.
- Snort event decoding.
- Centralised event classification.
- Security alert indexing.
- Dashboard-based incident investigation.
- Source-based event filtering.
- Identification of previously unseen IDS signatures.

---

## 7. MITRE ATT&CK Mapping

The detected laboratory scenarios were mapped to relevant MITRE ATT&CK techniques based on the adversary behaviours they represent.

| Tactic | Technique ID | Technique Name | Mapped Scenario |
| --- | --- | --- | --- |
| Reconnaissance | T1595.001 | Active Scanning: Scanning IP Blocks | Nmap host discovery and controlled network probes |
| Discovery | T1046 | Network Service Discovery | TCP SYN scanning of target services |
| Credential Access | T1110 | Brute Force | Controlled SSH and FTP authentication attempts |
| Initial Access | T1190 | Exploit Public-Facing Application | Simulated SQL injection attempt against an HTTP endpoint |
| Impact | T1498 | Network Denial of Service | High-rate repeated TCP SYN traffic at laboratory scale |

### 7.1 Technique References

- [T1595.001 - Scanning IP Blocks](https://attack.mitre.org/techniques/T1595/001/)
- [T1046 - Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/)
- [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [T1498 - Network Denial of Service](https://attack.mitre.org/techniques/T1498/)

### 7.2 Mapping Limitations

These mappings describe the adversary techniques that each controlled test scenario resembles.

They do not independently establish that the corresponding malicious objective was achieved.

For example:

- SSH and FTP authentication alerts do not establish successful credential compromise.
- A SQL injection signature does not establish successful application exploitation.
- High-rate TCP SYN traffic does not establish an actual denial of service.
- Network scanning signatures do not independently establish malicious intent.

The custom Snort detections did not automatically populate MITRE ATT&CK technique identifiers in Wazuh during this exercise.

Automated MITRE ATT&CK enrichment remains a recommended improvement.

---

## 8. Security Observations and Recommendations

### 8.1 Detection Severity

The SQL injection signature was the only custom Snort rule classified above Priority 0.

It was classified as:

```text
Classification: Web Application Attack
Priority: 1
```

This demonstrates that the original Snort signatures carried different security classifications.

However, the observed Wazuh events were generally classified under the same IDS event rule, 20101, with severity level 6 where shown.

This creates an opportunity to improve SIEM-side prioritisation.

### 8.2 Event Correlation

The custom detections currently operate primarily as independent signature-based alerts.

Related activity is not automatically combined into a single higher-severity incident.

For example, a sequence involving network scanning followed by repeated SSH authentication attempts from the same source may appear as multiple individual alerts.

**Recommendation:** Develop custom Wazuh correlation rules that identify related security events within defined timeframes and escalate suspicious sequences based on their combined behaviour.

This would extend the detection engineering approach used in my earlier RDP brute-force detection lab.

### 8.3 MITRE ATT&CK Integration

MITRE ATT&CK mappings were assigned during the investigation and documentation process.

The observed Wazuh events did not automatically provide technique-specific mappings for each custom Snort signature.

**Recommendation:** Create appropriate Wazuh classification rules and MITRE ATT&CK enrichment for the individual Snort signature identifiers.

This would improve investigation context, detection coverage reporting and analyst prioritisation.

### 8.4 Authentication Outcome Verification

The custom SSH and FTP rules identify traffic associated with authentication attempts.

However, the current detection evidence does not establish whether those attempts succeeded.

**Recommendation:** Integrate host-side authentication logs with the network IDS alerts.

Relevant evidence could include:

- Successful authentication logs.
- Failed authentication logs.
- Target account identifiers.
- Authentication timestamps.
- Source network addresses.
- Established session information.

Correlating network and endpoint evidence would help distinguish unsuccessful connection attempts from potential account compromise.

### 8.5 Recommended Detection Improvements

| Current Limitation | Recommended Improvement | Security Benefit |
| --- | --- | --- |
| Independent IDS alerts | Frequency-based Wazuh correlation | Identifies related suspicious activity |
| Generic Wazuh IDS classification | Signature-specific SIEM rules | Improves severity prioritisation |
| Manual MITRE ATT&CK mapping | Automated technique enrichment | Improves threat investigation context |
| Unknown authentication outcome | Host-side authentication log correlation | Distinguishes failed attempts from successful access |
| Signature-based SQL injection detection | Web application and server log correlation | Establishes whether exploitation succeeded |
| High-rate traffic detection without impact verification | Network and service availability monitoring | Distinguishes traffic anomalies from actual service disruption |

---

## 9. Challenges Faced

### 9.1 Sensitive Information Redaction

Several Wazuh event records contained source and destination IP addresses in multiple locations.

The addresses appeared in both structured event fields and the original `full_log` field.

In some records, the raw log wrapped network addresses across multiple lines, causing the initial redaction process to miss part of the duplicated information.

**Resolution:** A manual second-pass review was conducted to ensure sensitive network identifiers were consistently protected without removing relevant investigation evidence.

### 9.2 Excessive Redaction of Technical Evidence

During the initial evidence preparation, the redaction process removed part of the SQL injection request because the target network address appeared immediately alongside the request payload.

This affected the readability and technical value of the evidence.

**Resolution:** The redaction was refined to remove the sensitive network identifier while preserving the relevant detection context.

This demonstrated the importance of balancing sensitive information protection with evidence integrity.

### 9.3 Inconsistent Source and Target Pairings

The initial individual test run on 11 November used inconsistent source-to-target communication directions across the different scenarios.

For example, the SSH test conducted during the earlier exercise used a different communication direction from the later tests.

This made consolidated investigation and comparison more difficult.

**Resolution:** A further consolidated test pass was conducted on 12-13 November using a consistent attacker-to-target direction across all six custom detection scenarios.

This improved the reliability of the source-based investigation and made the resulting alerts easier to compare.

---

## Project Outcome

The project successfully demonstrated the deployment of Snort as a network intrusion detection system and its integration with Wazuh as a centralised SIEM platform.

All six custom detection scenarios were successfully observed in Wazuh, covering:

- ICMP network activity.
- SSH authentication attempts.
- FTP authentication attempts.
- TCP SYN scanning.
- High-rate TCP SYN traffic.
- SQL injection attempts.

The exercise also confirmed the ingestion of default Snort signatures and Wazuh's ability to classify IDS events and identify previously unseen alert signatures.

The Wazuh dashboard recorded 17,920 IDS events within a 24-hour monitoring window, while a consolidated source-specific query returned 90 matching events.

The project demonstrates practical experience in network security monitoring, IDS deployment, SIEM integration, signature-based detection engineering, security log investigation and MITRE ATT&CK mapping.

Further improvements include implementing custom SIEM correlation rules, automated MITRE ATT&CK enrichment, signature-specific severity classification and host-side authentication outcome verification.

---

## Tools and Technologies

- Snort IDS
- Wazuh SIEM
- Kali Linux
- Ubuntu
- Nmap
- Linux Command Line
- HTTP
- SSH
- FTP
- TCP/IP
- ICMP
- MITRE ATT&CK

Sensitive network identifiers have been excluded or masked for public documentation.
