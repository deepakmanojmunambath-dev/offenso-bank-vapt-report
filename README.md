# Vulnerability Assessment & Penetration Testing (VAPT) Report

**Target Application:** Offenso Bank (`bank.offenso.local`)  
**Assessor:** Deepak Manoj (ADIS 11th Batch)  
**Assessment Scope:** Web Application & API Security Assessment (Controlled Lab Environment)

---

## Table of Contents
1. [Clickjacking Vulnerability](#1-clickjacking-vulnerability)
2. [Stored Cross-Site Scripting (XSS) Vulnerability](#2-stored-cross-site-scripting-xss-vulnerability)
3. [Insecure Direct Object Reference (IDOR)](#3-insecure-direct-object-reference-idor)
4. [NoSQL Injection on Login Endpoint](#4-nosql-injection-on-login-endpoint)
5. [NoSQL Injection on Password Change Functionality](#5-nosql-injection-on-password-change-functionality)
6. [Business Logic Flaw with Parameter Pollution](#6-business-logic-flaw-with-parameter-pollution)

---

## Summary of Findings

| # | Vulnerability | Affected Component | Severity | CVSS v3.1 Score |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Clickjacking (UI Redressing) | Web Application UI (`/`) | Medium | 6.8 |
| 2 | Stored Cross-Site Scripting (XSS) | Messaging / User Input | High | 8.0 |
| 3 | Insecure Direct Object Reference (IDOR) | Messages API (`user_id` parameter) | High | 8.1 |
| 4 | NoSQL Injection (Login) | `/api/auth/login` | High | 8.6 |
| 5 | NoSQL Injection (Password Change) | `/api/user/change-password` | High | 8.8 |
| 6 | Business Logic Flaw & Parameter Pollution | University Fee Payment Module | Critical | 9.1 |

---

## 1. Clickjacking Vulnerability

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `https://offenso.local` (Research bank website) |
| **Affected Component** | Web Application UI (Home Page interactive elements) |
| **Related Reference** | CVE-2018-16056 (Clickjacking via missing `X-Frame-Options`) |
| **Severity / Risk Rating** | Medium |
| **CVSS v3.1 Score** | 6.8 |
| **Protocol / Port** | HTTP / 80 |

### Description
The application does not implement anti-clickjacking defenses such as `X-Frame-Options` or `Content-Security-Policy` (`frame-ancestors`) headers. Due to this misconfiguration, the application can be embedded inside an external `<iframe>`, allowing an attacker to trick authenticated users into clicking disguised UI elements.

### Proof of Concept (PoC)
1. Create a local malicious HTML file embedding `https://offenso.local` inside an invisible `<iframe>`.
2. Overlay a decoy button (such as *"Click here to win a prize"*) above an interactive button on the legitimate site.
3. Clicking the decoy button triggers the underlying action on the embedded bank application without the user's knowledge.

### Screenshot Evidence
![Clickjacking Proof of Concept](image2.png)

### Impact
* Unauthorized user actions performed within authenticated sessions
* Potential account manipulation and loss of user trust

### Recommendation
* Implement `X-Frame-Options: DENY` or `SAMEORIGIN`.
* Configure Content Security Policy with `frame-ancestors 'none'`.
* Regularly audit HTTP security headers.

### Classification & Conclusion
* **OWASP Top 10:** A05:2021 – Security Misconfiguration  
* **CWE:** CWE-1021 – Improper Restriction of Rendered UI Layers or Frames  
* **Conclusion:** Adding standard frame-protection response headers will immediately mitigate this UI redressing risk.

---

## 2. Stored Cross-Site Scripting (XSS) Vulnerability

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `bank.offenso.local` (Research bank website) |
| **Affected Component** | Messaging / User Input Functionality |
| **CVE** | Not assigned |
| **Severity / Risk Rating** | High / Critical |
| **CVSS v3.1 Score** | 8.0 |

### Description
Stored Cross-Site Scripting (XSS) occurs when malicious input is saved on the server and later rendered in a victim's browser without proper sanitization or output encoding. User input submitted in the messaging feature is stored and executed as JavaScript whenever the affected page is viewed.

### Proof of Concept (PoC)
1. Log in to the Offenso Bank application and navigate to the **Messages** section.
2. Enter and submit the following payload:
   ```html
   "><img src=x onerror=alert(1)>
   ```
3. When the stored message is loaded, the JavaScript payload executes automatically and triggers an alert dialog.

### Screenshot Evidence
![Stored XSS Proof of Concept](image3.png)

### Impact
* Arbitrary JavaScript execution in victim browsers
* Session hijacking, cookie theft, and unauthorized actions on behalf of users
* Application defacement and loss of user trust

### Recommendation
* Implement strict server-side input validation and context-aware output encoding before rendering stored data.
* Deploy a strict Content Security Policy (CSP) header to restrict script execution.

### Classification & Conclusion
* **OWASP Top 10:** A03:2021 – Injection  
* **CWE:** CWE-79 – Improper Neutralization of Input During Web Page Generation  
* **Conclusion:** Immediate input sanitization and output encoding are recommended to protect user sessions.

---

## 3. Insecure Direct Object Reference (IDOR)

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `bank.offenso.local` (Research bank website) |
| **Affected Component** | Messages API (`user_id` parameter) |
| **CVE** | Not assigned |
| **Severity / Risk Rating** | High / Critical |
| **CVSS v3.1 Score** | 8.1 |

### Description
An Insecure Direct Object Reference (IDOR) vulnerability exists in the messages API endpoint. The application relies solely on the client-supplied `user_id` parameter without verifying whether the authenticated user owns the requested resource, exposing other users' private messages.

### Proof of Concept (PoC)
1. Log in as a standard user and intercept the request to the messages API endpoint.
2. Modify the `user_id` parameter in the request to another user's ID.
3. Observe that private messages belonging to the other user are returned in the API response.

### Screenshot Evidence
![IDOR Proof of Concept](image4.png)

### Impact
* Unauthorized access to sensitive user messages and confidential data
* Violation of user privacy and potential escalation toward account compromise

### Recommendation
* Enforce strict server-side object-level authorization checks verifying resource ownership against the active session.
* Avoid exposing predictable sequential identifiers in API endpoints.

### Classification & Conclusion
* **OWASP Top 10:** A01:2021 – Broken Access Control  
* **CWE:** CWE-639 – Authorization Bypass Through User-Controlled Key  
* **Conclusion:** Server-side ownership validation must be enforced on all API endpoints.

---

## 4. NoSQL Injection on Login Endpoint

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `bank.offenso.local` (Research bank website) |
| **Affected Component** | Login Authentication API (`/api/auth/login`) |
| **CVE** | Not assigned |
| **Severity / Risk Rating** | High / Critical |
| **CVSS v3.1 Score** | 8.6 |

### Description
The `/api/auth/login` endpoint passes client-supplied JSON fields directly into NoSQL database queries without proper type checking or sanitization. Injecting NoSQL query operators into the authentication fields triggers abnormal server behavior and `500 Internal Server Error` responses.

### Proof of Concept (PoC)
1. Intercept the login POST request to `/api/auth/login` using **Burp Suite**.
2. Inject NoSQL query operators into the `email` and `password` JSON fields.
3. Forward the modified request and observe the `500 Internal Server Error` response caused by malformed query evaluation.

### Screenshot Evidence
![NoSQL Injection Login Proof of Concept](image5.png)

### Impact
* Potential authentication bypass and user enumeration
* Application instability and increased risk of account compromise

### Recommendation
* Strictly validate input types (enforce strings rather than nested JSON objects) and sanitize all JSON payloads.
* Use safe ODM/ORM query builders and configure generic error handling that does not expose internal stack traces.

### Classification & Conclusion
* **OWASP Top 10:** A03:2021 – Injection  
* **CWE:** CWE-943 – Improper Neutralization of Special Elements in Data Query Logic  
* **Conclusion:** Enforcing strict schema and type validation on authentication inputs is required immediately.

---

## 5. NoSQL Injection on Password Change Functionality

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `bank.offenso.local` (Research bank website) |
| **Affected Component** | Password Management API (`/api/user/change-password`) |
| **CVE** | Not assigned |
| **Severity / Risk Rating** | High / Critical |
| **CVSS v3.1 Score** | 8.8 |

### Description
The `/api/user/change-password` endpoint fails to validate the data type of the `currentPassword` field before passing it to the backend NoSQL query, allowing an attacker to inject NoSQL operators such as `{"$ne": null}`.

### Proof of Concept (PoC)
1. Log in as a valid user and intercept the password change request in **Burp Suite**.
2. Modify the `currentPassword` parameter to inject a NoSQL operator (e.g., `{"$ne": null}`).
3. Send the request and observe the `500 Internal Server Error` response confirming improper operator handling.

### Screenshot Evidence
![NoSQL Injection Password Change Proof of Concept](image6.png)

### Impact
* Potential password validation bypass and unauthorized password changes
* Full account takeover risk

### Recommendation
* Enforce strict schema validation rejecting objects/operators in string fields like `currentPassword`.
* Implement secure error handling and require multi-factor or secondary verification for password updates.

### Classification & Conclusion
* **OWASP Top 10:** A03:2021 – Injection  
* **CWE:** CWE-943 – Improper Neutralization of Special Elements in Data Query Logic  
