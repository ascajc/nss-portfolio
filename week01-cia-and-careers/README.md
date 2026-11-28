# Week 1: CIA case studies and career research

**Status:** done (peer review not done, see below)

## Aim
Part 1: apply the CIA triad (confidentiality, integrity, availability) to a real incident and say which principle was hit the most and why. I chose case C, the 2016 Dyn DNS DDoS attack.
Part 2: research entry-level SOC Analyst jobs and check how ready I am for them (skills gap table and action plan).

## Part 1: Dyn DDoS attack (21/10/2016)

### What happened
On 21/10/2016, attackers used malware called Mirai to take control of thousands of internet-connected devices, including cameras and routers. They made the devices send requests to Dyn all at once. This is called a distributed denial-of-service (DDoS) attack. Dyn ran a DNS service that helped people's browsers find websites. When Dyn became overloaded, many people had trouble reaching Twitter, Spotify, Reddit and Netflix for several hours [1].

### Primary impact: availability
A, availability, was hit the most. Availability means people can use a service when they need it. Even if a website was still running, people could struggle to reach it because Dyn could not give their browser its address [1].

### Secondary impacts
- **Confidentiality** means keeping private information private. The reports describe an outage. There was no reported evidence that the attack on Dyn exposed users' private data [2].
- **Integrity** means information and systems only change in ways people have authorised. There was no reported evidence that attackers changed Dyn's website address records. Integrity was affected on the cameras and routers, because Mirai changed what those devices did without their owners' permission [3].

### What could have made the attack smaller
- **On the devices:** manufacturers could have given each device its own strong password. Owners could also have changed default passwords where possible. Mirai relied on common login details, so it would have had fewer devices to use against Dyn [4].
- **At Dyn:** filtering suspicious traffic and spreading requests across more servers could have kept more capacity free for real users [5].
- **For websites using Dyn:** setting up a second, independent DNS provider would have given browsers another place to get the website's address while Dyn was overloaded.

### Linking it to the module
- This was an **active attack**. The attackers did not just watch traffic, they flooded Dyn to stop the service working.
- The device problem breaks the **fail-safe defaults** principle. A device that ships with a shared default password starts in an unsafe state, when the safe default would be no access until the owner sets their own password.
- The fixes above work best together, which is the idea of **layering**: better device passwords mean fewer bots, filtering at Dyn handles the bots that are left, and a second DNS provider keeps sites reachable if both of those fail.

## Part 2: career research (SOC Analyst)

### About me
I expect to graduate in July 2027, probably towards the end of the month. I have the right to work in the UK. I can show employers my SOC lab and my CRM project. At Hasselfree Education, I work part-time as a student consultant, where I explain things clearly to students, handle personal data carefully and work to weekly targets.

### The three job postings
All three were open when I researched them in October 2026 and have closed since. I kept saved copies of each advert.

| Company | Role | Location | Link |
|---|---|---|---|
| UST | SOC Analyst (Level 1), Graduate Opportunity | Leeds, in person | [TARGETjobs](https://targetjobs.co.uk/jobs/soc-analyst-level-1-graduate-opportunity-230656) |
| Methods Business and Digital Technology | SOC Analyst, Tier 1 | London | [CyberSecurityJobsite](https://www.cybersecurityjobsite.com/job/5550992/soc-analyst-tier-1/) |
| Motorway Online Ltd | SOC Analyst (1 to 3 years' experience) | London, hybrid | [CyberSecurityJobsite](https://www.cybersecurityjobsite.com/job/5565815/soc-analyst/) |

### Company fit
- **UST:** The graduate scheme suits me because I want my first SOC role and I'm happy to work shifts. The main issue is that I'd need to move to Leeds to work in person.
- **Methods:** This is my best fit. It's in London, I'm open to shift work, and I've had some practice investigating alerts in Splunk. I still need hands-on practice with Microsoft Defender.
- **Motorway:** The London hybrid setup suits me, but they ask for one to three years of experience. I have useful lab experience, so I'd treat this as a stretch role.

### Skills gap analysis
I first rated myself against every requirement in October 2026. I updated the ratings in November after building my network monitoring lab in Hyper-V, where I wrote Suricata detection rules and searched Zeek connection logs in Splunk.

Wanted by: **U** = UST, **M** = Methods, **W** = Motorway.

| Required skill / qualification | Wanted by | I have this skill | Evidence / example | How to develop |
|---|---|---|---|---|
| Degree in Computer Science, cyber security or related | U, M | Developing | Final year, cyber security pathway, graduating July 2027 | Finish the degree |
| Interest in cyber security and how threats emerge | U | Yes | Chose the cyber security pathway; built my own SOC lab | Keep building lab projects |
| SOC purpose, alerts, incidents and case management | U | Developing | My lab raises alerts, but I haven't worked a full case yet | Top 3 skill 1: alert triage |
| Incident lifecycle (detection, triage, escalation) | U, W | Developing | Detection done in my lab; triage and escalation not practised yet | Top 3 skill 1: alert triage |
| Common threats (malware, phishing, brute force, unauthorised access) | U, W | Yes | NSS lectures on malware and authentication; I detected a brute-force attack in my lab | Keep up with threat reports |
| Networking basics (TCP/IP, ports, DNS, HTTP, firewalls) | U, M, W | Developing | Searched Zeek connection logs, but I still need a refresher | Top 3 skill 2: networking |
| Windows and Linux fundamentals | U, W | Developing | Use Windows every day and ran my lab on Hyper-V; started using Linux this year | Use Linux for my lab work |
| Endpoint, network and identity and access management concepts | U | Developing | Covered authentication and passwords in NSS week 3 | Top 3 skill 3: Microsoft security tools |
| SIEM and log analysis (Splunk) | U, M, W | Yes (basic) | Searched Zeek and Suricata logs in Splunk to investigate alerts | Top 3 skill 1: alert triage |
| IDS/IPS | M | Yes for IDS rules, Partly for IPS | Wrote and tested my own Suricata detection rules | Try Suricata in blocking (IPS) mode in my lab |
| Microsoft Defender, Sentinel or other EDR tools | M, W | Developing | Only Windows Security on my own PC | Top 3 skill 3: Microsoft security tools |
| MITRE ATT&CK and Indicators of Compromise (IoCs) | M, W | No | Not studied yet | Map the attacks in my lab to ATT&CK techniques |
| Cloud platforms (AWS, Azure, GCP) | W | Developing | My CRM is hosted on Render with a Neon database, but I haven't used AWS, Azure or GCP | The Microsoft Learn module covers Azure basics |
| Vulnerability management, SOAR | W | No | Only scanned my own PC with built-in Windows tools | NSS Lab 5 (Wapiti web scanning) |
| Scripting (Python, PowerShell, KQL) | M, W | Developing | Basic Python from my NSS labs | Weekly NSS labs; KQL in the Sentinel module |
| Certifications (Security+, CySA+) | U, M, W | No | None yet; my training is my university modules | Not in my top 3 yet; revisit after graduating |
| 1 to 3 years in a security role | W | No | My current job isn't a security role | Graduate SOC role first |
| Analytical and problem-solving skills | U, M, W | Yes | My Dyn analysis above; fixing my detection rules when they missed attacks | Alert triage practice |
| Written and verbal communication | U, M, W | Yes | Reports at university; explaining funding and options clearly to students at work | Write up each lab investigation |
| Fast-paced team work | U, M | Yes | My team works to weekly targets for each intake | - |
| Following processes and handling data carefully | U | Yes | I handle students' personal data under GDPR at work | - |
| Shift work and out-of-hours cover | U, M | Yes | Happy to work shifts | - |
| Knowing when to escalate | U, W | Yes | I pass tasks that are beyond my role to my senior | - |

### Action plan: top three skills to develop
- **Alert triage:** By 31/01/2027, I'll investigate three alerts from my lab. For each one, I'll record what triggered it, what evidence I found and whether I'd escalate it.
- **Networking:** By 28/02/2027, I'll use my Zeek logs to explain a DNS lookup and a TCP connection, including which devices and ports were involved.
- **Microsoft security tools:** By 31/03/2027, I'll complete a beginner Microsoft Learn module on Sentinel or Defender and practise using sample data to investigate one alert.

### Peer review
I don't currently have a classmate to peer review my work, so the paired review and joint reflection from the week 2 sheet are not done.

## Reflection
The Dyn case helped me understand availability. A website can still be running, but if DNS fails, people can't reach it. Comparing the adverts showed me how much the experience requirements vary, even when the job titles look similar. I also realised I find it easier to explain a skill when I can show a rule I wrote or a log I investigated.

One limitation is that I only compared three adverts, all for UK SOC roles, so this is a snapshot of what employers want rather than the whole market. My ratings are also my own, so the lab evidence matters more than the Yes or No.

## References
Accessed 27/11/2026.
1. The Open University (n.d.) *Learning from major cyber security incidents*, Case study 3: the Mirai botnet. OpenLearn. https://www.open.edu/openlearn/digital-computing/learning-major-cyber-security-incidents/content-section-4
2. Krebs, B. (2016) *Hacked Cameras, DVRs Powered Today's Massive Internet Outage*. Krebs on Security, 21 October. https://krebsonsecurity.com/2016/10/hacked-cameras-dvrs-powered-todays-massive-internet-outage/
3. Antonakakis, M. et al. (2017) *Understanding the Mirai Botnet*. 26th USENIX Security Symposium. https://faculty.cc.gatech.edu/~mbailey/publications/usesec17_mirai.pdf
4. Rapid7 (2016) *Mirai FAQ: When IoT Attacks*. Rapid7 blog, 25 October. https://www.rapid7.com/blog/post/2016/10/25/mirai-faq-when-iot-attacks/
5. Network World (2016) *How the Dyn DDoS attack unfolded*. https://www.networkworld.com/article/956598/how-the-dyn-ddos-attack-unfolded.html
