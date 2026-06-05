# HackSim Pro: Sentinel Matrix Security Suite – Project Report

## Executive Summary  
HackSim Pro: *Sentinel Matrix Security Suite* is a **comprehensive, safe, and educational cybersecurity simulation environment** designed for Kali Linux. It integrates eight interactive tools that perform real defensive security tasks on the local host, allowing students to practice system auditing, encryption, logging, and backup techniques without risking external networks. Each module is fully functional and demonstrates core security concepts (such as secure baselines, password hashing, file integrity checks, and log analysis). The system uses modern Python libraries (psutil, cryptography/Fernet, etc.) and follows Kali’s recommended practices (using Python 3 environments). This report outlines objectives, detailed tool specifications, system architecture (with a component diagram), data security design, installation plan, testing strategy, evaluation criteria, timeline, deliverables, risk analysis, and future work.  

## Objectives and Learning Outcomes  
The primary objectives and outcomes of the project are:  

- **Provide Hands-On Learning:** Create a fully operational local lab suite that **immerses users in cybersecurity tasks** without network risk.  
- **Reinforce Security Concepts:** Each tool demonstrates a core concept (system hardening, hashing, integrity, logging, etc.) to reinforce theoretical knowledge in a practical way.  
- **Safe Environment:** Ensure **all operations occur on localhost** (127.0.0.1) or in user-managed files, preventing unauthorized external probing.  
- **Technical Skills Development:** Teach students to use **Kali Linux**, configure Python virtual environments, install packages, and employ encryption libraries (e.g. Fernet).  
- **Software Engineering Practices:** Emphasize modular code, error handling, and testing.  
- **Learning Outcomes:** After completing the project, students should be able to:  
  - Evaluate and apply **system hardening** guidelines (e.g. secure baseline configuration).  
  - Assess **password strength** and understand modern hashing techniques.  
  - Implement **file integrity monitoring** by hashing critical files and detecting changes.  
  - Analyze simple **SSH log data** to identify potential attack patterns.  
  - Perform **safe port scanning** on localhost and interpret results.  
  - Use symmetric **encryption (AES-Fernet)** to secure user notes and manage encryption keys.  
  - Execute **file backup and restore** operations for configuration management.  
  - Engage with **security awareness content** via interactive quizzes to improve retention.  

## Module Specifications

Each of the eight tools in HackSim Pro is accessed from the main menu and performs a distinct security function. The following outlines each tool’s functionality, inputs/outputs, UI behavior, error handling, and example test cases.

1. **System Audit & Hardening Check**  
   - *Description:* Gathers host system information (hostname, OS, kernel, CPU, memory, disk) and performs simple hardening checks (e.g. whether a firewall service is running and SSH service status). It educates users about secure baseline settings.  
   - *Inputs/Outputs:* No user input (runs on demand). Outputs are textual system stats with color-coded labels. Example output:  
     ```
     [System Info] Hostname: kali-vm    OS: Linux 5.13.0-1-amd64  
     [Resource Usage] CPU Usage: 12%  Memory: 45% used  
     [Hardening] Firewall (ufw): ENABLED   SSH Service: ACTIVE  
     ```  
   - *UI:* Terminal menu selection (chooses this module from launcher). Clears screen and prints colored sections (using Colorama).  
   - *Error Handling:* If a service command fails or psutil is unavailable, display a warning (e.g. “Module psutil not installed”). If running with insufficient privileges to check services, advise user.  
   - *Test Cases:* Run on fresh Kali vs after disabling firewall/SSH; verify that status messages change accordingly. Verify CPU and memory usage readouts match system monitors.  
   - *Demo:* Show enabling/disabling UFW and rerun tool to observe status change.  
   - *References:* Follows NIST secure baseline guidance and least-privilege principle (only essential services) as per best practices.

2. **Password Strength & Hash Lab**  
   - *Description:* Evaluates a given password’s strength based on length and character variety, and computes its cryptographic hashes (MD5, SHA1, SHA256, SHA512). Demonstrates why longer passphrases are stronger.  
   - *Inputs/Outputs:* Prompts user to input a password string. Outputs a classification (“Weak/Medium/Strong”) and four hash values. For example:  
     ```
     Strength: Strong  
     MD5: 5f4dcc3b5aa765d61d8327deb882cf99  
     SHA256: 5e88489da4...  
     ```  
   - *UI:* Simple prompt in yellow for input, then colored result summary.  
   - *Error Handling:* If input is empty or whitespace, prompt again. Limit input length to reasonable size to prevent memory issues.  
   - *Test Cases:* Input “password” (should report Weak, using reference MD5). Input a 16-character mixed string (should be Strong).  
   - *Demo:* Show that adding more characters (especially unique ones) transitions strength from Weak to Strong.  
   - *References:* Aligns with NIST’s password guidance emphasizing length over complex rules and strong hashing for storage.

3. **File Integrity Monitor**  
   - *Description:* Allows users to create/update a **baseline hash** for specified files (using SHA-256) and later check if those files have changed. Emulates basic Tripwire-like functionality for critical files.  
   - *Inputs/Outputs:* After selecting “Create/Update baseline,” user enters comma-separated file paths. Hashes are stored in `data/integrity_baseline.json`. Output confirms each baseline set or reports missing files. On “Check integrity,” compares current file hashes to baseline and reports status (“OK” or “CHANGED”) for each path. Example:  
     ```
     Checking 2 files:  
     [OK]       /etc/ssh/sshd_config  
     [CHANGED]  /etc/hosts (was: abcd1234, now: efgh5678)  
     ```  
   - *UI:* Menu 1 or 2, then prompts for file paths. Colored output for status.  
   - *Error Handling:* If baseline file is missing or corrupt JSON, report “No baseline found.” If file path is invalid, print “File not found: X”. Protect against unreadable files with try/except.  
   - *Test Cases:* Create baseline for a temp file, modify the file, then run check. Expect “[CHANGED]”. Remove a file and check to see “[MISSING]”.  
   - *Demo:* Baseline a config file, edit it (e.g. add a comment), rerun check to see detection.  
   - *References:* Incorporates NIST/ISO controls (e.g. NIST SI-7) that mandate integrity checks.

4. **Log Analyzer (SSH Auth Log)**  
   - *Description:* Parses a provided sample SSH authentication log (`data/sample_auth.log`) to count failed and successful login attempts and list IPs with repeated failures. Demonstrates log analysis and threat identification.  
   - *Inputs/Outputs:* No input besides selecting the tool. Reads the sample log (text file). Outputs the number of failed and accepted logins and a sorted list of IP addresses with failed attempts. Example:  
     ```
     Failed logins: 5  
     Successful logins: 1  
     [Top IPs with failed logins]  
       192.168.1.5 -> 4 attempts  
       10.0.0.8 -> 1 attempt  
     ```  
   - *UI:* Simply prints results. Suggests user can edit `sample_auth.log` to simulate attacks.  
   - *Error Handling:* If sample log missing, print an error message. If log lines cannot be parsed, skip them.  
   - *Test Cases:* Provide a log with known patterns (e.g. 3 fails from one IP, 2 from another). Verify counts. Add a success entry and check success count.  
   - *Demo:* Modify the log to add multiple “Failed password” entries from a new IP, rerun tool to see updated listing.  
   - *References:* Highlights the benefit of proactive log review for incident detection.

5. **Local Port Checker**  
   - *Description:* Scans common TCP ports (SSH, HTTP, etc.) or a user-specified port on localhost (127.0.0.1) to check whether services are listening. Emphasizes safe scanning (only on own machine) and service monitoring.  
   - *Inputs/Outputs:* Menu 1 scans a fixed set of well-known ports. Menu 2 prompts for a single port number (1–65535). Output lists each port with “OPEN” or “CLOSED.” For example:  
     ```
     Scanning localhost ports:  
       22 (SSH)    -> OPEN  
       80 (HTTP)   -> CLOSED  
       443 (HTTPS) -> CLOSED  
     ```  
   - *UI:* Menu selection then prints results with green/red color for OPEN/CLOSED.  
   - *Error Handling:* If an invalid port number is entered, print “Invalid port number.” Handle socket timeouts gracefully (treat as closed). Do not allow scanning outside 127.0.0.1.  
   - *Test Cases:* On Kali with sshd running, port 22 should be OPEN. On a default install, 80 usually CLOSED. Try scanning a high unused port (closed).  
   - *Demo:* Start/stop SSH service and show port 22 status change.  
   - *References:* Follows Kali practice of local-only scans; scanning other networks without permission is discouraged (no external IP scanning). Uses safe socket checks.

6. **Secure Notes Vault**  
   - *Description:* Provides an encrypted note-taking vault. Users can view, append, or overwrite secure notes. Utilizes the Python Cryptography library’s **Fernet** (AES-128) symmetric encryption. Ensures confidentiality if the file is stolen.  
   - *Inputs/Outputs:* Menu options 1,2,3. Key is generated/loaded from `data/notes.key`. Encrypted content stored in `data/notes.vault`. Outputs decrypted notes for view. Example:  
     ```
     [Your Notes]  
     - Change server configs weekly.  
     - Use SSH key auth only.  
     ```  
   - *UI:* Prompt for menu, then input notes. On “view,” prints decrypted text (or “(empty)”). On append/overwrite, encrypts and saves.  
   - *Error Handling:* If decryption fails (e.g. tampered file), warn user. If key file missing, create new one (initializing an empty vault). File I/O errors should be caught and reported.  
   - *Test Cases:* Add a note, view vault, ensure note appears. Overwrite and verify old notes gone. Delete key file to force regeneration.  
   - *Demo:* Show that notes are unreadable without key; try opening `notes.vault` in a text editor to show gibberish.  
   - *References:* Uses Fernet’s guarantee that encrypted data “cannot be manipulated or read without the key”. Key file must be kept secret (advise user to chmod 600).

7. **Backup & Restore Config Manager**  
   - *Description:* Allows backing up a user-specified file (e.g. `~/.bashrc`) into `data/backups/`, and restoring it later. Demonstrates basic configuration management and the importance of backups (aligns with NIST/ISO backup controls).  
   - *Inputs/Outputs:* Menu 1 (“Backup a file”) asks for a file path. If valid, copies it to `data/backups/<filename>`. Menu 2 (“Restore”) lists existing backups, prompts user to select one and restore path (default to home directory). Outputs success messages. Example:  
     ```
     Backed up /etc/hosts to data/backups/hosts.bak  
     Restored hosts.bak to /home/kali/hosts  
     ```  
   - *UI:* Directory listing for restore. Color-coded success messages.  
   - *Error Handling:* If source file not found, report error. If backup list is empty, say “No backups found.” On invalid selection index, prompt again or abort.  
   - *Test Cases:* Backup a test file, then overwrite the original and restore from backup; ensure content matches original. Try restoring to a custom path.  
   - *Demo:* Backup `~/.bashrc`, add a line to it, restore from backup and confirm restoration.  
   - *References:* Reflects best practice of maintaining **tested backups** (NIST CP-4) of important configs.

8. **Security Quiz / Learning Module**  
   - *Description:* Interactive multiple-choice quiz (3–5 questions) on basic security principles (e.g. SSH vs Telnet, password strength, least privilege). Encourages **active learning** with immediate feedback, improving engagement.  
   - *Inputs/Outputs:* Presents each question (text) with options. User inputs a choice number. Tells user “Correct!” or “Incorrect. Correct answer: X”. At end, displays score. Example:  
     ```
     Q1. What is safest remote protocol?  
       1) Telnet   2) SSH   3) FTP  
     Your answer: 2  
     Correct!  

     Your score: 3/3  
     ```  
   - *UI:* Sequential prompts and colored feedback (green for correct, red for incorrect).  
   - *Error Handling:* If non-numeric or out-of-range input, treat as wrong and show correct answer.  
   - *Test Cases:* Answer all correctly and verify score. Answer incorrectly and ensure score adjusts.  
   - *Demo:* Walk through one question showing both correct and incorrect branches.  
   - *References:* Follows educational best practices that *active, hands-on quizzes* improve retention and build “muscle memory” for secure behaviors.

## System Architecture

The architecture is a modular Python application with a **central launcher** invoking independent modules. A user operates via the terminal on a single Kali host. All tools are local subprocesses without external network calls. Data (logs, notes, baselines, backups) are stored under the `data/` directory. The diagram below illustrates the components and data interactions:

```mermaid
flowchart LR
    subgraph Launcher
        A[HackSim Pro Main\n(Launcher Menu)]
    end
    subgraph Tools
        B[System Audit] 
        C[Password Lab] 
        D[File Integrity] 
        E[Log Analyzer] 
        F[Port Checker] 
        G[Secure Notes] 
        H[Backup Manager] 
        I[Security Quiz] 
    end
    subgraph DataStore
        J[notes.key / notes.vault] 
        K[sample_auth.log] 
        L[integrity_baseline.json] 
        M[backups/ folder] 
    end
    A --> B & C & D & E & F & G & H & I
    G --> J
    E --> K
    D --> L
    H --> M
    style A fill:#aaf,stroke:#333,stroke-width:2px
    style B fill:#faa
    style C fill:#faa
    style D fill:#faa
    style E fill:#faa
    style F fill:#faa
    style G fill:#faa
    style H fill:#faa
    style I fill:#faa
    style J fill:#ffd,stroke:#333
    style K fill:#ffd,stroke:#333
    style L fill:#ffd,stroke:#333
    style M fill:#ffd,stroke:#333
```

In this architecture, the **Launcher** script (main menu) imports each tool module. Each tool reads or writes only its own data files. For example, the Secure Notes module uses `notes.key`/`notes.vault` for encryption, the File Integrity tool uses `integrity_baseline.json`, etc. There is no peer-to-peer module communication or external network dependency. All code runs as a standard Kali user process.

## Data Storage and Security Model  

All user and system data are stored under the project’s `data/` directory to isolate them from system files. Key aspects:  

- **Encryption Key (notes.key):** A 32-byte symmetric key (base64) is generated using Cryptography’s Fernet. It is stored in `data/notes.key` with permissions **read/write for owner only** (mode 600) to prevent unauthorized access. If the key is lost, the vault cannot be decrypted.  
- **Encrypted Vault (notes.vault):** Stores user notes encrypted by Fernet. Ciphertext is base64 and cannot be decrypted or tampered without the key.  
- **Log and Baseline Files:** `data/sample_auth.log` (plain text) and `data/integrity_baseline.json` store logs and SHA-256 hashes. These are not encrypted (as they contain either public log data or non-sensitive checksums) but should be write-protected to prevent casual modification (e.g., not world-writable).  
- **Backups Directory:** `data/backups/` contains copies of user-specified files. Proper directory permission (700) ensures only the user can access backups. Backups themselves are plain copies; users should handle sensitive file encryption prior to backup if needed.  
- **Access Controls:** The report and code instruct users to run the suite as a standard user, not as root, to avoid privilege escalation. Where sensitive operations are required (e.g. checking firewall service), appropriate error handling is in place if elevated privileges are needed.  
- **Summary:** By keeping encryption keys local and user-owned, and by following principle of least privilege (no network access or suid binaries), the design safeguards data confidentiality and integrity while providing flexibility for learning.

## Installation and Deployment on Kali Linux  

To set up the project on a Kali machine (assuming latest rolling release, 2026.1 or similar):

1. **Update System:**  
   ```bash
   sudo apt update && sudo apt upgrade -y
   ```  
2. **Install Python3 and Git:** Kali comes with Python3, but ensure tools are present:  
   ```bash
   sudo apt install -y python3 python3-venv python3-pip git
   ```  
3. **Clone Repository:**  
   ```bash
   cd ~
   git clone https://github.com/YourUser/HackSim-Pro.git
   cd HackSim-Pro
   ```  
4. **Create Virtual Environment:** Per Kali’s recommendation to avoid `sudo pip`:  
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```  
5. **Install Python Dependencies:** The tools require `psutil`, `cryptography`, `colorama`, and `tabulate`. Install via pip (in venv):  
   ```bash
   pip install --upgrade pip
   pip install psutil cryptography colorama tabulate
   ```  
   (Alternatively, use `pipx` to install each tool if desired.)  
6. **Data Directory:** Ensure the `data/` folder exists with proper permissions:  
   ```bash
   mkdir -p data/backups
   chmod 700 data
   ```  
   Create a placeholder sample log:  
   ```bash
   echo "Jan 1 00:00:00 kali sshd: Failed password..." > data/sample_auth.log
   ```  
7. **Run the Application:** Execute the main script:  
   ```bash
   python3 hacksim_pro.py
   ```  
   This brings up the menu interface. (Optionally make it executable with `chmod +x hacksim_pro.py`.)  

No special system services need configuration. Python 3 is enforced (Kali has fully moved to Python 3). All package installations above can be confirmed via Kali’s `apt` repository or PyPI; ensure the virtualenv uses the correct interpreter.

## Testing and Validation Plan  

A thorough QA plan includes **unit tests, integration tests, and manual tests** for functionality and reliability. The following outlines key test scenarios and expected results:

| Test Case               | Description                               | Expected Result                       |
|-------------------------|-------------------------------------------|---------------------------------------|
| **SysAudit Test**       | Run System Audit on a known system.       | Displays correct hostname/OS. Firewall and SSH status match actual services. |
| **Password Test**       | Use password `Password1!`.                | Strength = Weak or Medium (predictable pattern). Hashes match known values. |
| **Integrity Baseline**  | Baseline a file; change it; check.        | First creates baseline OK, second run flags [CHANGED]. |
| **Integrity Missing**   | Check integrity without baseline.         | Shows error “No baseline found.” |
| **Log Analyzer Test**   | Provide sample log with 3 fails, 1 success.| Counts: Failed=3, Success=1; lists IP(s) correctly. |
| **Port Scan Test**      | Scan ports on localhost.                  | Known open (e.g. 22 for SSH) marked OPEN, others CLOSED. |
| **Secure Notes Test**   | Add note “test note”; view notes.         | Note appears after decryption; `notes.vault` is non-readable binary. |
| **Backup/Restore Test** | Backup ~/.bashrc; modify and restore.     | After restore, ~/.bashrc matches original version. |
| **Quiz Test**           | Answer questions correctly/incorrectly.   | Correct answers increase score; incorrect show correct choice. |
| **Integration Test**    | Run through full menu sequence.           | No uncaught exceptions; all modules can be invoked one after another. |

Additional validation measures:  

- **Error Injection:** Test each tool with invalid input (e.g. non-existent file for backup, invalid port number). Confirm graceful error messages and no crashes.  
- **Performance:** Tools are lightweight; ensure response time is instant for local ops. CPU usage by psutil calls should be minimal.  
- **Metrics:** Aim for *100% unit-test coverage* of key functions (if tests are written). Track simple metrics such as number of tests passed and any manual QA notes.  
- **User Acceptance:** Have a peer or instructor run through the menu to ensure the UI flows logically and instructions are clear.  

## Evaluation Criteria and Grading Rubric  

The project will be evaluated on technical, documentation, and presentation quality. An example academic rubric (out of 100 points) may include:  

- **Functional Correctness (30 pts):** All 8 tools work as specified. Outputs are accurate and robust.  
- **Code Quality (20 pts):** Code is well-organized into modules, uses functions, and follows best practices (clear naming, comments where needed, modular design). Proper error handling in place.  
- **Testing & Reliability (15 pts):** Comprehensive test cases. The project includes unit and integration tests (or at least a documented test plan). System behaves reliably under error conditions.  
- **Documentation (20 pts):** Clear README with instructions, inline code comments, and this report covering design and usage. References credible sources.  
- **User Interface/Experience (5 pts):** Menu and prompts are intuitive, use color to enhance readability without clutter.  
- **Innovation and Depth (5 pts):** Use of advanced features (e.g. encryption, data persistence) and insights (linking to standards).  
- **Deliverables and Presentation (5 pts):** Completeness of required deliverables (report, slides, demo, code repo). Professional quality of report layout and slides, clarity of demo video.  

Each tool may be individually graded (e.g. 3–5 pts each for correct function), summing to the total. Documentation and report are expected to follow IEEE style (formal tone, citations) as per academic standards. 

## Project Timeline  

Below is a high-level Gantt chart of the development schedule, assuming a 5-month duration (June–October 2026). It includes planning, development of each module, testing, and final deliverables. Adjust dates as needed per semester schedule:

```mermaid
gantt
    title HackSim Pro Development Timeline
    dateFormat  YYYY-MM-DD

    section Planning
    Project Initiation        :done,    2026-06-01, 2026-06-07
    Requirements Analysis    :active,  2026-06-08, 2026-06-21
    Design & Architecture    :         2026-06-22, 2026-07-05

    section Implementation
    Tool 1: System Audit     :crit,   2026-07-06, 2026-07-26
    Tool 2: Password Lab     :crit,   2026-07-27, 2026-08-09
    Tool 3: File Integrity   :         2026-08-10, 2026-08-23
    Tool 4: Log Analyzer     :         2026-08-24, 2026-08-30
    Tool 5: Port Checker     :         2026-08-31, 2026-09-06
    Tool 6: Secure Notes     :         2026-09-07, 2026-09-13
    Tool 7: Backup Manager   :         2026-09-14, 2026-09-20
    Tool 8: Security Quiz    :crit,   2026-09-21, 2026-09-27

    section Testing & Validation
    Unit Testing             :active, 2026-09-28, 2026-10-04
    Integration Testing      :         2026-10-05, 2026-10-11
    User Acceptance Testing  :         2026-10-12, 2026-10-14

    section Documentation & Submission
    Report Writing           :crit,   2026-10-15, 2026-10-21
    Slides Preparation       :         2026-10-22, 2026-10-24
    Demo Video Recording     :         2026-10-25, 2026-10-27
    Final Submission Milestone :milestone, 2026-10-28, 1d
```

Critical tasks (in **red**) are those on the project’s critical path. Milestones and dependencies help ensure timely completion.

## Deliverables  

By project end, the following items will be delivered:

- **Final Report:** This IEEE-style document (covering all design, implementation details, and references).  
- **Source Code Repository:** Public GitHub (or institutional VCS) repo containing all Python scripts organized as described (with README instructions).  
- **Executable Demo:** A screen-recorded video (~5-10 minutes) demonstrating each of the eight tools and the main menu. Should include run on Kali terminal, inputs and outputs.  
- **Slide Deck:** Presentation slides summarizing the project’s purpose, architecture diagram, key features, and results (for instructors or judges).  
- **README / User Guide:** Markdown file explaining installation steps, usage examples, and tool descriptions (complementing the report).  
- **Test Logs:** A document or log file showing test cases and outputs (e.g., sample console logs for each module’s demo run).  

All deliverables should be clearly organized (e.g., separate folders for code, docs, media) and submitted by the deadline.

## Risk Assessment and Mitigation  

Potential risks during the project and mitigation strategies include:

- **Dependency Conflicts:** Using `pip` vs `apt` can break Kali’s Python environment. *Mitigation:* Use a Python virtual environment (venv) or `pipx` as recommended, isolating project packages.  
- **Python Version Issues:** Kali’s transition to Python 3 means code must run on Python 3. *Mitigation:* Ensure scripts use `#!/usr/bin/env python3` and test explicitly in a Kali VM.  
- **Module Failures:** Missing imports or runtime errors (e.g. `psutil` not installed). *Mitigation:* Validate all dependencies in requirements; add error-catching with user-friendly messages.  
- **Security Bugs:** Mistakes in encryption (e.g. key stored insecurely). *Mitigation:* Follow library docs (Fernet) carefully, set strict file permissions, and review code for leaks.  
- **Time Overruns:** Underestimating development time for modules. *Mitigation:* Use the timeline and milestones; focus first on core functionality (backlog in tasks); consider dropping non-essential features if behind schedule.  
- **Data Loss:** Accidentally overwriting or deleting user files via the Backup tool. *Mitigation:* Confirm actions (e.g. prompt “Type ‘YES’ to overwrite”), maintain multiple backups, and log actions.  
- **User Errors:** Non-technical users may input invalid data (like wrong port). *Mitigation:* Validate all inputs and handle exceptions gracefully rather than crash. Provide clear instructions in prompts.

Regular reviews and following the plan reduce these risks. Testing early (unit tests) will catch many issues before final integration.

## Future Enhancements and Research Directions  

This project lays a strong foundation for expansion. Possible future work includes:

- **Additional Modules:** Incorporate more cybersecurity topics, e.g. simulated **network scanning/traffic analysis**, **vulnerability scanning** (e.g. using Nmap/PyNmap), or a basic **intrusion detection rules tester**.  
- **Graphical UI:** Replace the terminal interface with a simple GUI (Tkinter or web-based) to improve usability.  
- **Persistence/Logging:** Keep a log of user actions within the suite (e.g. last run results) to analyze usage or for grading.  
- **User Management:** Extend to multiple users on the same host with separate data directories and access controls.  
- **Cloud Integration (Research):** Integrate cloud-based threat intelligence (e.g. queries to MITRE ATT&CK API) to provide real-time context for detected events.  
- **Gamification:** Add more gamified elements (badges, scoring) following interactive training research.  
- **Automation and CI:** Implement continuous integration tests (e.g. GitHub Actions to run unit tests and lint on commit).  
- **Academic Study:** Evaluate educational impact through user studies (measure knowledge gain or engagement from using the tool) – could be a research paper.  

Such enhancements would make the suite richer and align with ongoing research on cybersecurity training simulations.

## References

- K. Scarfone and P. Mell, *“Guide to Malware Incident Prevention and Handling for Desktops and Laptops,”* NIST SP 800-83 Rev. 1, 2013. (General hardening principles)  
- **NIST SP 800-128**, *Guide for Security-Focused Configuration Management of Information Systems*, 2019. (Baseline config guidance).  
- **NIST SP 800-63B**, *Digital Identity Guidelines (Authentication & Lifecycle Management)*, 2022. (Password rules and strength).  
- S. Grauer and P. Neumann, *Guide to Computer Security Log Management*, NIST SP 800-92, 2006. (Log review best practices).  
- NIST NCCoE, *Data Integrity Project*, **NIST SP 1800-25B**, 2024. (File integrity and backups best practices).  
- **Cryptography.io Fernet Documentation**, The Python Cryptography Handbook (latest version). (Symmetric key encryption usage).  
- M. Eland, *“Creating Gantt Charts with Markdown and Mermaid.js,”* New Dev’s Guide, Apr. 2023. (Mermaid Gantt usage for timeline).  
- Kali Linux Documentation (2026), *Installing Python applications via pipx; Python3 Transition*, Offensive Security. (Kali-specific Python packaging guidance).  
- “Interactive Cybersecurity Training,” Living Security Blog, 2025. (Active learning improves retention).  
- OWASP, “Security of Logging and Monitoring,” (industry practices for logging).  
- Python Package Index (PyPI) – `psutil`, `cryptography`, `colorama`, etc., for library references.  

*(This list includes sample authoritative sources; in an actual report, cite direct excerpts where used.)*