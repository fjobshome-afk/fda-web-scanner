import { GoogleGenAI, Type } from "@google/genai";
import { ScanResult, Threat, RemediationScript, ScanOptions } from "../types";

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

async function withRetry<T>(fn: () => Promise<T>, maxRetries = 3): Promise<T> {
  let lastError: any;
  for (let i = 0; i < maxRetries; i++) {
    try {
      return await fn();
    } catch (error: any) {
      lastError = error;
      const isQuotaError = error.message?.toLowerCase().includes("quota") || 
                          error.status === "RESOURCE_EXHAUSTED" ||
                          (error.error && error.error.code === 429);
      
      if (isQuotaError && i < maxRetries - 1) {
        const delay = Math.pow(2, i) * 2000 + Math.random() * 1000;
        console.warn(`Quota exceeded, retrying in ${Math.round(delay)}ms... (Attempt ${i + 1}/${maxRetries})`);
        await new Promise(resolve => setTimeout(resolve, delay));
        continue;
      }
      throw error;
    }
  }
  throw lastError;
}

export async function generateRemediationScripts(threats: Threat[], url: string): Promise<RemediationScript[]> {
  const prompt = `
You are an expert cybersecurity incident responder. A website (${url}) has been scanned and the following threats were detected:

${JSON.stringify(threats, null, 2)}

Your task is to generate specific remediation scripts and configuration snippets to help the website owner clean the malware, remove backdoors, block cloaking, and secure their server.
Provide practical, copy-pasteable code blocks (e.g., bash commands to find/delete malicious files, .htaccess rules to block bad bots or IPs, PHP snippets to sanitize inputs, or Nginx configs).

Return the response as a JSON array of objects.
`;

  try {
    const response = await withRetry(() => ai.models.generateContent({
      model: "gemini-3.1-pro-preview",
      contents: prompt,
      config: {
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              title: { type: Type.STRING, description: "A short title for the script (e.g., 'Remove PHP Backdoors', 'Block Malicious IPs in .htaccess')" },
              language: { type: Type.STRING, description: "The programming or configuration language (e.g., 'bash', 'apache', 'nginx', 'php')" },
              code: { type: Type.STRING, description: "The actual code or commands to execute." },
              description: { type: Type.STRING, description: "Explanation of what the script does and how to use it safely." },
            },
            required: ["title", "language", "code", "description"],
          },
        },
      },
    }));

    const text = response.text;
    if (!text) {
      throw new Error("AI analysis returned an empty response.");
    }

    try {
      // Clean up markdown formatting if present (e.g. ```json ... ```)
      // Use a more robust regex to find the JSON array/object boundaries
      let cleanedText = text.trim();
      const match = cleanedText.match(/```(?:json)?\s*([\s\S]*?)\s*```/);
      if (match && match[1]) {
        cleanedText = match[1].trim();
      } else {
        // Fallback: Try to find the first '[' and last ']' if no markdown blocks
        const firstBracket = cleanedText.indexOf('[');
        const lastBracket = cleanedText.lastIndexOf(']');
        if (firstBracket !== -1 && lastBracket !== -1 && lastBracket > firstBracket) {
           cleanedText = cleanedText.substring(firstBracket, lastBracket + 1);
        }
      }
      return JSON.parse(cleanedText) as RemediationScript[];
    } catch (parseError) {
      console.error("Failed to parse AI response:", text);
      throw new Error("Failed to parse the remediation scripts from the AI.");
    }
  } catch (error: any) {
    console.error("Gemini API Error:", error);
    throw new Error(error.message || "Failed to generate remediation scripts. Please try again.");
  }
}

export async function analyzeFiles(files: {name: string, content: string}[], options: ScanOptions): Promise<ScanResult> {
  const activeChecks = Object.entries(options.checks)
    .filter(([_, isEnabled]) => isEnabled)
    .map(([check]) => check)
    .join(", ");

  let filesContent = "";
  let totalChars = 0;
  const MAX_CHARS = 100000; // Limit to ~100k characters to avoid token limits

  for (const file of files) {
    if (totalChars > MAX_CHARS) break;
    const contentToAppend = `\n\n--- FILE: ${file.name} ---\n${file.content}`;
    if (totalChars + contentToAppend.length > MAX_CHARS) {
      filesContent += contentToAppend.substring(0, MAX_CHARS - totalChars) + "\n...[TRUNCATED]";
      break;
    } else {
      filesContent += contentToAppend;
      totalChars += contentToAppend.length;
    }
  }

  const prompt = `
You are an expert cybersecurity analyst. Analyze the provided source code files from a website.
Your goal is to detect any signs of backdoors, malware, cloaking, phishing, or other security vulnerabilities.

User-defined Scan Options:
- Active Vulnerability Checks: ${activeChecks || "None"}. Only report threats related to these active checks. If a check is disabled, ignore those types of vulnerabilities.

Analyze the following files based on the active checks:
1.  **Source Code:** Look for obfuscated JavaScript, suspicious iframes, hidden elements (cloaking), known malware signatures, crypto-miners, backdoor shells (e.g., in PHP), SQL injection vulnerabilities, malicious CSS, or dangerous SQL dumps.

Provide a comprehensive security report.

${filesContent}
`;

  try {
    const response = await withRetry(() => ai.models.generateContent({
      model: "gemini-3.1-pro-preview",
      contents: prompt,
      config: {
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            riskScore: {
              type: Type.NUMBER,
              description: "A score from 0 to 100, where 100 is the most risky.",
            },
            riskLevel: {
              type: Type.STRING,
              description: "One of: Low, Medium, High, Critical",
            },
            summary: {
              type: Type.STRING,
              description: "A brief summary of the overall security posture and findings.",
            },
            threats: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  type: { type: Type.STRING, description: "One of: Malware, Backdoor, Cloaking, Phishing, Other" },
                  severity: { type: Type.STRING, description: "One of: Low, Medium, High, Critical" },
                  description: { type: Type.STRING, description: "Detailed description of the threat." },
                  evidence: { type: Type.STRING, description: "Snippet of code that indicates the threat." },
                  location: { type: Type.STRING, description: "The specific location where the threat was found (e.g., 'File: index.php, Line 45')." },
                  impact: { type: Type.STRING, description: "The potential impact of this vulnerability if exploited." },
                  exploitationMethods: { type: Type.STRING, description: "Common methods attackers use to exploit this vulnerability." },
                },
                required: ["type", "severity", "description", "evidence", "location", "impact", "exploitationMethods"],
              },
            },
            headerAnalysis: {
              type: Type.OBJECT,
              properties: {
                missingHeaders: { type: Type.ARRAY, items: { type: Type.STRING } },
                presentHeaders: { type: Type.ARRAY, items: { type: Type.STRING } },
                vulnerabilities: { type: Type.ARRAY, items: { type: Type.STRING } },
              },
              description: "Leave these empty as we are scanning files, not live HTTP headers.",
            },
            recommendations: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: "Actionable recommendations to improve the website's security.",
            },
          },
          required: ["riskScore", "riskLevel", "summary", "threats", "recommendations"],
        },
      },
    }));

    const text = response.text;
    if (!text) {
      throw new Error("AI analysis returned an empty response.");
    }

    try {
      let cleanedText = text.trim();
      const match = cleanedText.match(/```(?:json)?\s*([\s\S]*?)\s*```/);
      if (match && match[1]) {
        cleanedText = match[1].trim();
      } else {
        const firstBrace = cleanedText.indexOf('{');
        const lastBrace = cleanedText.lastIndexOf('}');
        if (firstBrace !== -1 && lastBrace !== -1 && lastBrace > firstBrace) {
           cleanedText = cleanedText.substring(firstBrace, lastBrace + 1);
        }
      }
      const result = JSON.parse(cleanedText) as ScanResult;
      if (!result.headerAnalysis) {
        result.headerAnalysis = { missingHeaders: [], presentHeaders: [], vulnerabilities: [] };
      }
      return result;
    } catch (parseError) {
      console.error("Failed to parse AI response:", text);
      throw new Error("Failed to parse the security report from the AI. The response was malformed.");
    }
  } catch (error: any) {
    console.error("Gemini API Error:", error);
    if (error.message?.includes("API key not valid")) {
      throw new Error("Invalid API Key. Please check your Gemini API Key configuration.");
    }
    if (error.message?.includes("quota")) {
      throw new Error("API Quota exceeded. Please try again later.");
    }
    throw new Error(error.message || "Failed to analyze the files with AI. Please try again.");
  }
}

export async function analyzeWebsite(url: string, html: string, headers: Record<string, string>, options: ScanOptions): Promise<ScanResult> {
  const activeChecks = Object.entries(options.checks)
    .filter(([_, isEnabled]) => isEnabled)
    .map(([check]) => check)
    .join(", ");

  const prompt = `
You are an expert cybersecurity analyst. Analyze the provided HTML source code and HTTP headers of the website: ${url}.
Your goal is to detect any signs of backdoors, malware, cloaking, phishing, or other security vulnerabilities.

User-defined Scan Options:
- Scan Depth: ${options.scanDepth} (Note: Base your analysis on the provided HTML, but infer potential vulnerabilities in linked pages if depth is Shallow or Deep).
- Active Vulnerability Checks: ${activeChecks || "None"}. Only report threats related to these active checks. If a check is disabled, ignore those types of vulnerabilities.
- Excluded File Types: ${options.excludeTypes || "None"}. Ignore any linked resources or scripts matching these extensions.

Analyze the following based on the active checks:
1.  **HTML Content:** Look for obfuscated JavaScript, suspicious iframes, hidden elements (cloaking), known malware signatures, crypto-miners, or backdoor shells.
2.  **HTTP Headers:** Evaluate the security headers (e.g., Content-Security-Policy, X-Frame-Options, Strict-Transport-Security). Identify missing critical headers or misconfigurations.

Provide a comprehensive security report.

Website URL: ${url}

--- HTTP HEADERS ---
${JSON.stringify(headers, null, 2)}

--- HTML CONTENT (Truncated to first 30000 characters) ---
${html.substring(0, 30000)}
`;

  try {
    const response = await withRetry(() => ai.models.generateContent({
      model: "gemini-3.1-pro-preview",
      contents: prompt,
      config: {
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            riskScore: {
              type: Type.NUMBER,
              description: "A score from 0 to 100, where 100 is the most risky.",
            },
            riskLevel: {
              type: Type.STRING,
              description: "One of: Low, Medium, High, Critical",
            },
            summary: {
              type: Type.STRING,
              description: "A brief summary of the overall security posture and findings.",
            },
            threats: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  type: { type: Type.STRING, description: "One of: Malware, Backdoor, Cloaking, Phishing, Other" },
                  severity: { type: Type.STRING, description: "One of: Low, Medium, High, Critical" },
                  description: { type: Type.STRING, description: "Detailed description of the threat." },
                  evidence: { type: Type.STRING, description: "Snippet of code or header that indicates the threat." },
                  location: { type: Type.STRING, description: "The specific location where the threat was found (e.g., 'Line 45 in HTML', 'HTTP Response Header: X-Powered-By', 'Inline Script Tag')." },
                  impact: { type: Type.STRING, description: "The potential impact of this vulnerability if exploited." },
                  exploitationMethods: { type: Type.STRING, description: "Common methods attackers use to exploit this vulnerability." },
                },
                required: ["type", "severity", "description", "evidence", "location", "impact", "exploitationMethods"],
              },
            },
            headerAnalysis: {
              type: Type.OBJECT,
              properties: {
                missingHeaders: {
                  type: Type.ARRAY,
                  items: { type: Type.STRING },
                  description: "List of important security headers that are missing.",
                },
                presentHeaders: {
                  type: Type.ARRAY,
                  items: { type: Type.STRING },
                  description: "List of important security headers that are present.",
                },
                vulnerabilities: {
                  type: Type.ARRAY,
                  items: { type: Type.STRING },
                  description: "List of vulnerabilities found in the headers.",
                },
              },
              required: ["missingHeaders", "presentHeaders", "vulnerabilities"],
            },
            recommendations: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: "Actionable recommendations to improve the website's security.",
            },
          },
          required: ["riskScore", "riskLevel", "summary", "threats", "headerAnalysis", "recommendations"],
        },
      },
    }));

    const text = response.text;
    if (!text) {
      throw new Error("AI analysis returned an empty response.");
    }

    try {
      // Clean up markdown formatting if present
      let cleanedText = text.trim();
      const match = cleanedText.match(/```(?:json)?\s*([\s\S]*?)\s*```/);
      if (match && match[1]) {
        cleanedText = match[1].trim();
      } else {
        // Fallback: Try to find the first '{' and last '}' if no markdown blocks
        const firstBrace = cleanedText.indexOf('{');
        const lastBrace = cleanedText.lastIndexOf('}');
        if (firstBrace !== -1 && lastBrace !== -1 && lastBrace > firstBrace) {
           cleanedText = cleanedText.substring(firstBrace, lastBrace + 1);
        }
      }
      return JSON.parse(cleanedText) as ScanResult;
    } catch (parseError) {
      console.error("Failed to parse AI response:", text);
      throw new Error("Failed to parse the security report from the AI. The response was malformed.");
    }
  } catch (error: any) {
    console.error("Gemini API Error:", error);
    if (error.message?.includes("API key not valid")) {
      throw new Error("Invalid API Key. Please check your Gemini API Key configuration.");
    }
    if (error.message?.includes("quota")) {
      throw new Error("API Quota exceeded. Please try again later.");
    }
    throw new Error(error.message || "Failed to analyze the website with AI. Please try again.");
  }
}
