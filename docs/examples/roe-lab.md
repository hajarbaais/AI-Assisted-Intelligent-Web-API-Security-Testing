# Rules of Engagement - WARDEN lab

## 1. Parties and contacts
Client: WARDEN project lab (our own machines)      Testers: Member A, Member B
Emergency contact: Lab owner, +212 600 000 000

## 2. Test window
From: 2026-12-01 08:00    To: 2027-02-28 18:00
Allowed hours: any time (lab)

## 3. In scope
- localhost:3000
- localhost:5002
- localhost:5013
- Excluded paths: /rest/admin/application-configuration

## 4. Out of scope
- Any host other than the lab containers listed above
- Any third-party service (CDN, fonts, analytics)

## 5. Allowed tests
Reconnaissance, web vulnerabilities, API vulnerabilities, access control.

## 6. Forbidden tests
Denial of service, social engineering, physical access.

## 7. Intensity and limits
Intensity: safe
Maximum rate: 10 requests per second

## 8. Test accounts
user: alice / bob      admin: admin1   (passwords sent separately)

## 9. Data handling
Evidence stored locally, deleted 30 days after the report.
