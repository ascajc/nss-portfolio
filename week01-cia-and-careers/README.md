# Week 1: CIA case studies and career research

**Status:** Part 1 done, Part 2 in progress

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
<!-- In progress: job links, company fit, skills gap table, top-3 action plan -->

## Reflection
<!-- In progress -->

## References
Accessed 27/11/2026.
1. The Open University (n.d.) *Learning from major cyber security incidents*, Case study 3: the Mirai botnet. OpenLearn. https://www.open.edu/openlearn/digital-computing/learning-major-cyber-security-incidents/content-section-4
2. Krebs, B. (2016) *Hacked Cameras, DVRs Powered Today's Massive Internet Outage*. Krebs on Security, 21 October. https://krebsonsecurity.com/2016/10/hacked-cameras-dvrs-powered-todays-massive-internet-outage/
3. Antonakakis, M. et al. (2017) *Understanding the Mirai Botnet*. 26th USENIX Security Symposium. https://faculty.cc.gatech.edu/~mbailey/publications/usesec17_mirai.pdf
4. Rapid7 (2016) *Mirai FAQ: When IoT Attacks*. Rapid7 blog, 25 October. https://www.rapid7.com/blog/post/2016/10/25/mirai-faq-when-iot-attacks/
5. Network World (2016) *How the Dyn DDoS attack unfolded*. https://www.networkworld.com/article/956598/how-the-dyn-ddos-attack-unfolded.html
