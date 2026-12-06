# Assessment Approach & Reflection

## How I Approached the 4 Hours

When I first read through the DISCO Senior Security Engineer assessment, I took a bit of time to break down what was actually being asked and how to fit it into the 4-hour window. To keep things manageable, I decided to split the work into two 2-hour blocks: **Part 1** on Friday afternoon, and **Part 2** on Saturday afternoon.

### Part 1: The Weekend Incident (Friday Afternoon)

Once I got into Part 1, I realised pretty quickly that two hours wasn't going to be enough to sift through all the logs, piece together the timeline, and write up both the live response and the incident review on my own. So I decided to bring Gemini in, not just to spit out answers, but to act as a work companion.

Using it as a sounding board made a big difference. I could prompt it to pull out specific details, ask for hints when I wanted to test my own thinking, and use it to fill in the gaps. I'm not an expert in every technology in Trackhouse's stack (especially Terraform and Django), so having an assistant I could ask to explain how a particular OIDC condition or `signed_cookies` setup behaves in practice was genuinely helpful.

### Part 2: Security Review of PR #1842 (Saturday Afternoon)

Part 2 felt harder, not so much because the scenario was overly complex, but because of the time it takes to do a thorough code review properly. At first glance, SecBot's scanner report looked pretty straightforward. It wasn't until I worked through the code with Gemini that I realised how many gaps the automated scanner had missed, especially around cross-tenant authorisation and IDORs.

To be completely honest, even though I hold a Graduate Diploma in Software Development, this is an area where my hands-on skills have gotten a bit rusty. I could read and understand what the Django views and serialisers were doing, but I didn't immediately spot all of the security vulnerabilities on my own. Once Gemini walked through them with me, everything clicked—and if I'd had more time, I would have liked to spend it fixing the code myself directly.

## My Overall Take on the Assessment

Having said that, I really liked how the assessment was organised. One thing I would have found super helpful upfront is an application and network diagram showing how the pieces connect. This is something I ended up generating with AI so I could scope the architecture before getting buried in the logs.

Part 1 gave me a really clear picture of the day-to-day scenarios I'd be dealing with at DISCO if I'm successful in the role, which I enjoyed. Part 2 was more of a stretch: even though I've written plenty of scripts, solutions, and playbooks over the years, I don't really consider myself a developer anymore. It's an area I've always liked, just not one my most recent roles have required me to stay sharp in.

## Moving Forward & Thank You

So, would I still like to continue with my application for the role? **For sure.** Even though this exercise highlighted a couple of areas where I'm a bit rusty, none of them feel like showstoppers, they're simply skills I need to refresh and keep building on, which is part of what excites me about the role.

Lastly, thank you to the DISCO team for putting together such a thoughtful, realistic assessment and for the opportunity to go through it.

---

## Submission Files

### DISCO - Security Engineer
- [Assessment (`assessment.md`)](assessment.md)

### Part 1 - Weekend Incident
- [Part 1A: Live Incident Response (`part1a-incident-response.md`)](part1a-incident-response.md)
- [Part 1B: Blameless Incident Review (`part1b-incident-review.md`)](part1b-incident-review.md)

### Part 2 - PR #1842 Security Review
- [Part 2: Security Code Review (`part2-code-review.md`)](part2-code-review.md)
- [Updated Serialisers (`shares/serializers.py`)](shares/serializers.py)
- [Updated Views (`shares/views.py`)](shares/views.py)
- [Security Regression Tests (`shares/tests.py`)](shares/tests.py)

### Assessment Debrief
- [Assessment Approach and Reflection (`README.md`)](README.md)

___

## Diagrams
## AWS - CI/CD Architecture

![Architecture](diagrams/aws-cicd-architecture.svg)

## Data Flow

![Data Flow](diagrams/app-data-flow.svg)