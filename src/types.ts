export interface ScanResult {
  riskScore: number; // 0-100, 100 being most risky
  riskLevel: "Low" | "Medium" | "High" | "Critical";
  threats: Threat[];
  headerAnalysis: {
    missingHeaders: string[];
    presentHeaders: string[];
    vulnerabilities: string[];
  };
  recommendations: string[];
  summary: string;
  scanDate?: string;
}

export interface Threat {
  type: "Malware" | "Backdoor" | "Cloaking" | "Phishing" | "Other";
  severity: "Low" | "Medium" | "High" | "Critical";
  description: string;
  evidence: string;
  location?: string;
  impact?: string;
  exploitationMethods?: string;
}

export interface RemediationScript {
  title: string;
  language: string;
  code: string;
  description: string;
}

export interface ScanOptions {
  scanDepth: "Single Page" | "Shallow" | "Deep";
  checks: {
    malware: boolean;
    xss: boolean;
    sqli: boolean;
    headers: boolean;
    outdated: boolean;
  };
  excludeTypes: string;
}
