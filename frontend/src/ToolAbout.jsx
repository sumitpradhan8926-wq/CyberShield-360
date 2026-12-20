import React from "react";
import {
  ArrowLeft,
  ShieldCheck,
  Globe,
  FileSearch,
  Lock,
  Mail,
  QrCode,
  Network,
  ScanLine,
} from "lucide-react";

const toolData = {
  "about-Phishing Detector": {
    icon: ShieldCheck,
    title: "About Phishing Detector",
    description:
      "The Phishing Detector analyzes URLs and identifies possible phishing or malicious links.",
    sections: [
      {
        title: "What is Phishing?",
        text: "Phishing is a cyber attack where attackers create fake websites or links to trick users into sharing sensitive information such as passwords, banking details or personal data.",
      },
      {
        title: "How it Works",
        text: "The tool analyzes different URL characteristics and checks for suspicious patterns that may indicate a phishing attempt.",
      },
      {
        title: "What it Checks",
        text: "It checks HTTPS usage, IP-based URLs, suspicious characters, keywords, URL length and other common phishing indicators.",
      },
      {
        title: "Security Benefit",
        text: "It helps users identify suspicious links before opening them and reduces the risk of phishing attacks.",
      },
    ],
  },

  "about-Website Checker": {
    icon: Globe,
    title: "About Website Checker",
    description:
      "The Website Checker analyzes a website's security configuration and identifies possible security weaknesses.",
    sections: [
      {
        title: "What is Website Security?",
        text: "Website security protects websites and users from attacks, data theft, unauthorized access and other cyber threats.",
      },
      {
        title: "How it Works",
        text: "The tool checks the target website's SSL certificate, security headers, cookies, DNS information, technologies and common open ports.",
      },
      {
        title: "What it Checks",
        text: "It analyzes SSL, HSTS, CSP, X-Frame-Options, cookies, DNS records, HTTPS redirection and common ports.",
      },
      {
        title: "Security Benefit",
        text: "It helps identify configuration problems that could make a website more vulnerable to attacks.",
      },
    ],
  },

  "about-File Security": {
    icon: FileSearch,
    title: "About File Security",
    description:
      "The File Security tool validates supported file content, calculates a SHA-256 hash, and reports the status of an available antivirus scanner.",
    sections: [
      {
        title: "What is File Security?",
        text: "File security helps identify potentially dangerous files before they are opened or executed on a computer.",
      },
      {
        title: "How it Works",
        text: "The backend validates supported content signatures, hashes uploaded bytes, and applies limited filename and content-type mismatch heuristics. It does not execute uploaded files.",
      },
      {
        title: "What it Checks",
        text: "It checks file size and supported content, calculates SHA-256, reports extension or MIME mismatches, and uses ClamAV when the server has clamscan installed. Without an available antivirus engine, the result remains UNKNOWN.",
      },
      {
        title: "Security Benefit",
        text: "Findings are indicators only. A heuristic score or a clean antivirus result does not guarantee that a file is safe.",
      },
    ],
  },

  "about-Password Analyzer": {
    icon: Lock,
    title: "About Password Analyzer",
    description:
      "The Password Analyzer evaluates password strength and helps users create stronger passwords.",
    sections: [
      {
        title: "Why Password Security Matters",
        text: "Weak passwords can be guessed or cracked by attackers and may allow unauthorized access to accounts.",
      },
      {
        title: "How it Works",
        text: "The analyzer evaluates password characteristics such as length, character variety and common patterns.",
      },
      {
        title: "What it Checks",
        text: "It checks password length, uppercase and lowercase letters, numbers, special characters and common weak patterns.",
      },
      {
        title: "Security Benefit",
        text: "It helps users understand password strength and improve their account security.",
      },
    ],
  },

  "about-Email Analyzer": {
    icon: Mail,
    title: "About Email Header Analyzer",
    description:
      "The Email Header Analyzer examines email headers to identify authentication results and possible spoofing indicators.",
    sections: [
      {
        title: "What is an Email Header?",
        text: "An email header contains technical information about an email, including sender details, mail servers, authentication results and delivery information.",
      },
      {
        title: "How it Works",
        text: "The analyzer parses the raw email header and examines sender information, SPF, DKIM, DMARC, received headers and IP information.",
      },
      {
        title: "What it Checks",
        text: "It checks email authentication, sender information, received headers, IP addresses and possible spoofing indicators.",
      },
      {
        title: "Security Benefit",
        text: "It helps users identify suspicious or potentially spoofed emails before trusting them.",
      },
    ],
  },

  "about-QR Scanner": {
    icon: QrCode,
    title: "About QR Scanner",
    description:
      "The QR Scanner analyzes QR code content and identifies potentially suspicious links or information.",
    sections: [
      {
        title: "What is QR Security?",
        text: "QR codes can contain websites, payment information, contact details or other data. Attackers can use malicious QR codes to redirect users to unsafe websites.",
      },
      {
        title: "How it Works",
        text: "The scanner reads the QR code using the camera or an uploaded image and analyzes the decoded content.",
      },
      {
        title: "What it Checks",
        text: "It checks URLs, suspicious patterns, IP-based links, payment information and other potentially risky content.",
      },
      {
        title: "Security Benefit",
        text: "It helps users understand whether a QR code contains potentially unsafe information before interacting with it.",
      },
    ],
  },

  "about-IP / DNS Lookup": {
    icon: Network,
    title: "About IP / DNS Lookup",
    description:
      "The IP / DNS Lookup tool collects network and DNS information about a domain or IP address.",
    sections: [
      {
        title: "What is DNS?",
        text: "DNS translates domain names into IP addresses so computers can locate websites and network services.",
      },
      {
        title: "How it Works",
        text: "The tool resolves domain names, retrieves DNS records and performs additional IP and reverse DNS analysis.",
      },
      {
        title: "What it Checks",
        text: "It can check A, AAAA, CNAME, MX, NS, TXT and other DNS records along with IP information.",
      },
      {
        title: "Security Benefit",
        text: "It provides useful network information for security analysis and investigation.",
      },
    ],
  },

  "about-Port Scanner": {
    icon: ScanLine,
    title: "About Port Scanner",
    description:
      "The Port Scanner checks authorized systems for accessible network ports and services.",
    sections: [
      {
        title: "What is Port Scanning?",
        text: "Port scanning is a technique used to identify which network ports are open and potentially available for services.",
      },
      {
        title: "How it Works",
        text: "The scanner sends connection requests to selected ports and checks whether those ports are accessible.",
      },
      {
        title: "What it Checks",
        text: "It can identify open, closed or filtered ports and help determine which network services may be exposed.",
      },
      {
        title: "Security Benefit",
        text: "It helps security teams find unnecessarily exposed services and reduce the attack surface of authorized systems.",
      },
    ],
  },
};

function ToolAbout({ tool, onBack }) {
  const data = toolData[tool];

  if (!data) {
    return (
      <div className="tool-about-page">
        <button className="tool-about-back" onClick={onBack}>
          <ArrowLeft size={18} />
          Back
        </button>

        <div className="tool-about-card">
          <h1>About Security Tool</h1>
          <p>Information about this security tool is not available yet.</p>
        </div>
      </div>
    );
  }

  const Icon = data.icon;

  return (
    <div className="tool-about-page">
      <div className="tool-about-header">
        <button className="tool-about-back" onClick={onBack}>
          <ArrowLeft size={18} />
          Back
        </button>

        <div className="tool-about-title">
          <div className="tool-about-icon">
            <Icon size={30} />
          </div>

          <div>
            <h1>{data.title}</h1>
            <p>{data.description}</p>
          </div>
        </div>
      </div>

      <div className="tool-about-content">
        {data.sections.map((section, index) => (
          <div className="tool-about-section" key={index}>
            <h2>{section.title}</h2>
            <p>{section.text}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

export default ToolAbout;