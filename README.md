#  Intrusion Detection System (IDS)

##  Overview

This project is a **Python-based Intrusion Detection System (IDS)** that simulates network traffic and detects common cyber attacks such as SYN flood, port scanning, and ICMP flood.

It is designed as a beginner-friendly cybersecurity project to understand network-level attack detection using packet analysis.

---

##  Features

*  SYN Flood Detection
*  Port Scanning Detection
*  ICMP Flood Detection
*  Simulated Packet Generation
*  Debug Output for Analysis

---

##  Technologies Used

* Python
* Scapy
* Collections (defaultdict)

---

##  Project Structure

```
Intrusion-Detection-System/
│── main.py
│── requirements.txt
│── README.md
│── .gitignore
```

---

##  Installation & Setup

### 1️⃣ Clone the repository

```
git clone https://github.com/YOUR_USERNAME/Intrusion-Detection-System.git
cd Intrusion-Detection-System
```

### 2️⃣ Install dependencies

```
pip install -r requirements.txt
```

### 3️⃣ Run the project

```
python main.py
```

---

##  How It Works

* The system generates dummy packets (TCP, ICMP)
* Analyzes traffic in batches
* Applies detection rules:

  * High SYN packets → SYN Flood
  * Multiple ports → Port Scan
  * High ICMP → ICMP Flood
* Displays alerts in terminal

---

##  Sample Output

```
 Intrusion Detection System Started...

 Analyzing traffic batch 1...

[SYN] 192.168.1.5 -> 192.168.1.1
[ICMP] 192.168.1.3 -> 192.168.1.1

⚠️ SYN FLOOD DETECTED from 192.168.1.5
⚠️ PORT SCAN DETECTED from 192.168.1.3
```

---

## ⚠️ Important Notes

* Run terminal as Administrator (required for Scapy)
* This project uses simulated traffic (not real packet sniffing)
* For real-time detection, additional setup like Npcap is required

---

##  Future Enhancements

* Real-time packet sniffing
* GUI dashboard (Tkinter)
* Machine Learning-based detection
* Alert system (Email/Notification)

---

##  Author

**Jyoti Airey**
GitHub: https://github.com/Jyoti678

---

##  Support

If you like this project, give it a  on GitHub!
