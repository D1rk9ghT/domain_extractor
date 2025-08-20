# Burp Suite Domain Extractor (Filtered)

A Burp Suite extension (written in Python/Jython) that extracts **all domains and subdomains** from requests and responses while you browse through Burp.  

Unlike many other tools, this extension:
- ✅ Captures **bare domains** (e.g. `example.com`, `sub.example.co.in`)
- ✅ Captures **URLs with protocol** (`https://api.example.com`)
- ✅ Filters out noise (`.js`, `.css`, `.png`, `.jpg` etc.)
- ✅ Lets you choose scope mode:
  - **All Traffic** (any request passing through Burp)
  - **Only In-Scope** (only targets inside Burp’s scope)
- ✅ Displays domains in a custom Burp tab
- ✅ Export all domains to a `.txt` file

---

## 🔧 Installation

1. Clone this repo:
   ```bash
   git clone https://github.com/D1rk9ghT/domain_extractor.git
