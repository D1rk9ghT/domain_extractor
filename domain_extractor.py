# -*- coding: utf-8 -*-
#
# Burp Suite Extension - Clean Domain Extractor with Scope Filter
# Works with Jython in Burp Suite

from burp import IBurpExtender, IHttpListener, ITab
from java.io import PrintWriter
from javax.swing import JPanel, JButton, JScrollPane, JTextArea, JFileChooser, BoxLayout, JComboBox, SwingUtilities
import re

class BurpExtender(IBurpExtender, IHttpListener, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._stdout = PrintWriter(callbacks.getStdout(), True)
        callbacks.setExtensionName("Domain Extractor (Filtered)")

        self.domains = set()
        self.scope_mode = "All Traffic"

        # Valid TLDs (can be extended)
        self.valid_tlds = set([
            "com","org","net","gov","edu","io","co","us","uk","in","info","me","dev",
            "biz","xyz","club","online","shop","app","tech","site","ai","ca","pk","co.in"
        ])

        # File extensions to ignore
        self.ignore_exts = (".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".eot")

        # UI
        self.panel = JPanel()
        self.panel.setLayout(BoxLayout(self.panel, BoxLayout.Y_AXIS))

        self.scope_selector = JComboBox(["All Traffic", "Only In Scope"])
        self.scope_selector.setSelectedIndex(0)
        self.scope_selector.addActionListener(self.change_scope_mode)
        self.panel.add(self.scope_selector)

        self.text_area = JTextArea(20, 60)
        self.text_area.setEditable(False)
        scroll = JScrollPane(self.text_area)
        self.panel.add(scroll)

        export_btn = JButton("Export Domains to TXT", actionPerformed=self.export_domains)
        self.panel.add(export_btn)

        callbacks.registerHttpListener(self)
        callbacks.addSuiteTab(self)

        self._stdout.println("[+] Filtered Domain Extractor loaded.")

    def getTabCaption(self):
        return "Domain Extractor"

    def getUiComponent(self):
        return self.panel

    def change_scope_mode(self, event):
        self.scope_mode = self.scope_selector.getSelectedItem()
        self._stdout.println("[*] Scope mode set to: " + self.scope_mode)

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        try:
            url = self._helpers.analyzeRequest(messageInfo).getUrl()

            if self.scope_mode == "Only In Scope" and not self._callbacks.isInScope(url):
                return

            # Scan URL
            self.extract_domains(str(url))

            # Scan Request Body
            if messageIsRequest:
                request = messageInfo.getRequest()
                if request:
                    body_offset = self._helpers.analyzeRequest(request).getBodyOffset()
                    body = request[body_offset:]
                    self.extract_domains(self._helpers.bytesToString(body))
            else:
                # Scan Response Body
                response = messageInfo.getResponse()
                if response:
                    body_offset = self._helpers.analyzeResponse(response).getBodyOffset()
                    body = response[body_offset:]
                    self.extract_domains(self._helpers.bytesToString(body))

        except Exception as e:
            self._stdout.println("Error: " + str(e))

    def extract_domains(self, text):
        # Improved regex to avoid .js/.css false matches
        pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
        found = re.findall(pattern, text)

        for domain in found:
            domain = domain.lower()

            # Skip obvious non-domain endings
            if domain.endswith(self.ignore_exts):
                continue

            # Validate TLD
            tld = domain.split(".")[-1]
            if tld not in self.valid_tlds:
                continue

            # Avoid duplicates
            if domain not in self.domains:
                self.domains.add(domain)
                SwingUtilities.invokeLater(lambda d=domain: self.text_area.append(d + "\n"))

    def export_domains(self, event):
        chooser = JFileChooser()
        chooser.setDialogTitle("Save Domains as TXT")
        if chooser.showSaveDialog(self.panel) == JFileChooser.APPROVE_OPTION:
            file_path = chooser.getSelectedFile().getAbsolutePath()
            try:
                with open(file_path, "w") as f:
                    for domain in sorted(self.domains):
                        f.write(domain + "\n")
                self._stdout.println("[+] Domains exported to: " + file_path)
            except Exception as e:
                self._stdout.println("Error writing file: " + str(e))
