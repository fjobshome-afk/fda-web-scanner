import React, { useState, useEffect } from "react";
import { Shield, ShieldAlert, ShieldCheck, ShieldBan, Search, Activity, Server, Code, AlertTriangle, CheckCircle, Info, ChevronDown, ChevronUp, Wrench, Copy, Check, Sliders, Download, FileCode, UploadCloud, LogIn, LogOut, History, Eye } from "lucide-react";
import { motion, AnimatePresence } from "motion/react";
import { ScanResult, Threat, RemediationScript, ScanOptions } from "./types";
import { analyzeWebsite, analyzeFiles, generateRemediationScripts } from "./services/geminiService";

import { ThreatGroup } from "./components/ThreatGroup";
import { auth, db, signInWithGoogle, logout } from "./firebase";
import { onAuthStateChanged, User } from "firebase/auth";
import { collection, addDoc, query, where, orderBy, onSnapshot, serverTimestamp, getDocs, doc, updateDoc } from "firebase/firestore";

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [activeTab, setActiveTab] = useState<"scanner" | "history" | "monitors">("scanner");
  const [scanHistory, setScanHistory] = useState<any[]>([]);
  const [monitors, setMonitors] = useState<any[]>([]);
  const [isAuthReady, setIsAuthReady] = useState(false);
  const [scanMode, setScanMode] = useState<"url" | "file" | "folder">("url");
  const [url, setUrl] = useState("");
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [ipAddress, setIpAddress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanStep, setScanStep] = useState<string>("");

  // Scan Options
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [scanOptions, setScanOptions] = useState<ScanOptions>({
    scanDepth: "Single Page",
    checks: {
      malware: true,
      xss: true,
      sqli: true,
      headers: true,
      outdated: true,
      backdoors: true,
    },
    excludeTypes: ".jpg, .png, .css, .js",
  });

  // Remediation states
  const [isGeneratingScripts, setIsGeneratingScripts] = useState(false);
  const [remediationScripts, setRemediationScripts] = useState<RemediationScript[] | null>(null);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);

  // Collapsible states
  const [showThreats, setShowThreats] = useState(true);
  const [showHeaders, setShowHeaders] = useState(true);
  const [showRecommendations, setShowRecommendations] = useState(true);
  const [showRemediation, setShowRemediation] = useState(true);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (currentUser) => {
      setUser(currentUser);
      setIsAuthReady(true);
    });
    return () => unsubscribe();
  }, []);

  useEffect(() => {
    if (user && isAuthReady) {
      const q = query(collection(db, "scans"), where("userId", "==", user.uid), orderBy("scanDate", "desc"));
      const unsubscribe = onSnapshot(q, (snapshot) => {
        setScanHistory(snapshot.docs.map(doc => ({ id: doc.id, ...doc.data() })));
      }, (error) => {
        console.error("Error fetching history:", error);
      });
      return () => unsubscribe();
    } else {
      setScanHistory([]);
    }
  }, [user, isAuthReady]);

  useEffect(() => {
    if (user && isAuthReady) {
      const q = query(collection(db, "monitors"), where("userId", "==", user.uid), orderBy("createdAt", "desc"));
      const unsubscribe = onSnapshot(q, (snapshot) => {
        setMonitors(snapshot.docs.map(doc => ({ id: doc.id, ...doc.data() })));
      }, (error) => {
        console.error("Error fetching monitors:", error);
      });
      return () => unsubscribe();
    } else {
      setMonitors([]);
    }
  }, [user, isAuthReady]);

  useEffect(() => {
    if (!user || !isAuthReady || monitors.length === 0) return;

    if (Notification.permission === "default") {
      Notification.requestPermission();
    }

    const checkMonitors = async () => {
      for (const monitor of monitors) {
        if (monitor.status !== "active") continue;

        try {
          // Add a small delay between each monitor to avoid bursting API requests
          await new Promise(resolve => setTimeout(resolve, 2000));

          const response = await fetch("/api/fetch-url", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: monitor.url }),
          });

          if (!response.ok) continue;

          const data = await response.json();
          const { html, headers, url: finalUrl } = data;
          
          const contentToHash = html + JSON.stringify(headers);
          const msgBuffer = new TextEncoder().encode(contentToHash);
          const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
          const hashArray = Array.from(new Uint8Array(hashBuffer));
          const currentHash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');

          if (monitor.lastHash !== currentHash) {
            // Content changed! Run scan
            try {
              const result = await analyzeWebsite(finalUrl, html, headers, scanOptions);
              result.scanDate = new Date().toISOString();
              
              // Save scan to history
              await addDoc(collection(db, "scans"), {
                userId: user.uid,
                url: finalUrl,
                scanDate: result.scanDate,
                riskScore: result.riskScore,
                riskLevel: result.riskLevel,
                summary: result.summary,
                threats: result.threats,
                recommendations: result.recommendations
              });

              // Update monitor
              await updateDoc(doc(db, "monitors", monitor.id), {
                lastHash: currentHash,
                lastScanDate: result.scanDate,
                lastRiskScore: result.riskScore,
                lastRiskLevel: result.riskLevel
              });

              // Send notification if there are threats
              if (result.threats.length > 0 && Notification.permission === "granted") {
                new Notification("FDA Web Scanner Alert", {
                  body: `Changes detected on ${monitor.url}. ${result.threats.length} threats found! Risk: ${result.riskLevel}`,
                  icon: "/logo.png"
                });
              }
            } catch (scanErr: any) {
              if (scanErr.message?.includes("Quota")) {
                console.warn("Monitor scan skipped due to quota limit.");
                // Stop checking other monitors in this cycle if we hit quota
                break;
              }
              throw scanErr;
            }
          }
        } catch (err) {
          console.error("Error checking monitor:", monitor.url, err);
        }
      }
    };

    // Run every 5 minutes instead of every minute to save quota
    const intervalId = setInterval(checkMonitors, 300000);
    
    const needsInitialScan = monitors.some(m => m.status === 'active' && !m.lastHash);
    if (needsInitialScan) {
      // Small delay before initial check to avoid collision with other app starts
      setTimeout(checkMonitors, 5000);
    }

    return () => clearInterval(intervalId);
  }, [monitors, user, isAuthReady, scanOptions]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) {
      const filesArray = Array.from(e.target.files);
      // Filter out huge files to prevent browser crash (e.g., > 1MB)
      const validFiles = filesArray.filter((f: File) => f.size <= 1024 * 1024);
      setSelectedFiles(validFiles);
      if (validFiles.length < filesArray.length) {
        setError(`Some files were ignored because they exceed the 1MB size limit.`);
      } else {
        setError(null);
      }
    }
  };

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (scanMode === "url" && !url) return;
    if ((scanMode === "file" || scanMode === "folder") && selectedFiles.length === 0) return;

    setIsScanning(true);
    setError(null);
    setScanResult(null);
    setIpAddress(null);
    setRemediationScripts(null);

    try {
      if (scanMode === "url") {
        setScanStep("Fetching website content and headers...");
        
        let response;
        let data = "";
        let retries = 3;
        
        while (retries > 0) {
          response = await fetch("/api/fetch-url", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url }),
          });

          data = await response.text();
          
          if (data.includes("<title>Starting Server...</title>") || data.includes("Please wait while your application starts")) {
            retries--;
            if (retries === 0) {
              throw new Error("The server is currently starting up or restarting. Please wait a few seconds and try scanning again.");
            }
            setScanStep(`Server is starting up... retrying in 2 seconds (${retries} attempts left)`);
            await new Promise(resolve => setTimeout(resolve, 2000));
          } else {
            break;
          }
        }

        let parsedData;
        try {
          parsedData = JSON.parse(data);
        } catch (e) {
          console.error("Raw server response:", data);
          throw new Error(`Server returned an invalid response format. Raw response: ${data.substring(0, 150)}...`);
        }

        if (!response || !response.ok) {
          throw new Error(parsedData.error || "Failed to fetch URL");
        }

        const { html, headers, status, url: finalUrl, ipAddress: fetchedIp } = parsedData;
        setIpAddress(fetchedIp);

        setScanStep("Analyzing code and headers with AI...");
        const result = await analyzeWebsite(finalUrl, html, headers, scanOptions);
        result.scanDate = new Date().toISOString();
        
        setScanResult(result);
        if (user) {
          try {
            await addDoc(collection(db, "scans"), {
              userId: user.uid,
              url: finalUrl,
              scanDate: result.scanDate,
              riskScore: result.riskScore,
              riskLevel: result.riskLevel,
              summary: result.summary,
              threats: result.threats,
              recommendations: result.recommendations
            });
          } catch (e) {
            console.error("Error saving scan to history:", e);
          }
        }
      } else {
        // File Scan Mode
        setScanStep("Reading selected files...");
        const fileContents: {name: string, content: string}[] = [];
        
        for (const file of selectedFiles) {
          try {
            const text = await file.text();
            const fileName = (file as any).webkitRelativePath || file.name;
            fileContents.push({ name: fileName, content: text });
          } catch (err) {
            console.warn(`Could not read file ${file.name}`);
          }
        }

        if (fileContents.length === 0) {
          throw new Error("No readable text files found. Please upload valid source code files (HTML, PHP, JS, CSS, SQL, etc).");
        }

        setScanStep("Analyzing source code files with AI...");
        const result = await analyzeFiles(fileContents, scanOptions);
        result.scanDate = new Date().toISOString();
        
        setScanResult(result);
        if (user) {
          try {
            await addDoc(collection(db, "scans"), {
              userId: user.uid,
              url: scanMode === "folder" ? `Folder: ${selectedFiles.length} files` : `Files: ${selectedFiles.length} uploaded`,
              scanDate: result.scanDate,
              riskScore: result.riskScore,
              riskLevel: result.riskLevel,
              summary: result.summary,
              threats: result.threats,
              recommendations: result.recommendations
            });
          } catch (e) {
            console.error("Error saving scan to history:", e);
          }
        }
      }
    } catch (err: any) {
      console.error(err);
      setError(err.message || "An unexpected error occurred during the scan.");
    } finally {
      setIsScanning(false);
      setScanStep("");
    }
  };

  const handleGenerateScripts = async () => {
    if (!scanResult || scanResult.threats.length === 0) return;
    
    setIsGeneratingScripts(true);
    setError(null);
    
    try {
      const scripts = await generateRemediationScripts(scanResult.threats, url);
      setRemediationScripts(scripts);
      setShowRemediation(true);
    } catch (err: any) {
      console.error(err);
      setError(err.message || "Failed to generate remediation scripts.");
    } finally {
      setIsGeneratingScripts(false);
    }
  };

  const copyToClipboard = (text: string, index: number) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(index);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  const getRiskColor = (level: string) => {
    switch (level) {
      case "Low": return "text-green-500";
      case "Medium": return "text-yellow-500";
      case "High": return "text-orange-500";
      case "Critical": return "text-red-500";
      default: return "text-gray-500";
    }
  };

  const getRiskBg = (level: string) => {
    switch (level) {
      case "Low": return "bg-green-500/10 border-green-500/20";
      case "Medium": return "bg-yellow-500/10 border-yellow-500/20";
      case "High": return "bg-orange-500/10 border-orange-500/20";
      case "Critical": return "bg-red-500/10 border-red-500/20";
      default: return "bg-gray-500/10 border-gray-500/20";
    }
  };

  const getRiskIcon = (level: string) => {
    switch (level) {
      case "Low": return <ShieldCheck className="w-12 h-12 text-green-500" />;
      case "Medium": return <ShieldAlert className="w-12 h-12 text-yellow-500" />;
      case "High": return <ShieldBan className="w-12 h-12 text-orange-500" />;
      case "Critical": return <ShieldBan className="w-12 h-12 text-red-500" />;
      default: return <Shield className="w-12 h-12 text-gray-500" />;
    }
  };

  const downloadJSON = () => {
    if (!scanResult) return;
    const dataToDownload = {
      scanMode,
      target: scanMode === "url" ? url : `${selectedFiles.length} files`,
      ipAddress: scanMode === "url" ? ipAddress : undefined,
      ...scanResult
    };
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(dataToDownload, null, 2));
    const downloadAnchorNode = document.createElement('a');
    downloadAnchorNode.setAttribute("href", dataStr);
    downloadAnchorNode.setAttribute("download", "websec_scan_result.json");
    document.body.appendChild(downloadAnchorNode);
    downloadAnchorNode.click();
    downloadAnchorNode.remove();
  };

  const downloadPDF = async () => {
    if (!scanResult) return;
    try {
      const { jsPDF } = await import('jspdf');
      const doc = new jsPDF();
      
      doc.setFontSize(20);
      doc.text("FDA Web Scanner Report", 14, 22);
      
      doc.setFontSize(12);
      doc.text(`Target: ${scanMode === "url" ? url : `${selectedFiles.length} uploaded files`}`, 14, 32);
      let currentY = 40;
      if (scanMode === "url" && ipAddress) {
        doc.text(`IP Address: ${ipAddress}`, 14, currentY);
        currentY += 8;
      }
      if (scanResult.scanDate) {
        doc.text(`Scan Date: ${new Date(scanResult.scanDate).toLocaleString()}`, 14, currentY);
        currentY += 8;
      }
      doc.text(`Risk Score: ${scanResult.riskScore}/100`, 14, currentY);
      currentY += 8;
      doc.text(`Risk Level: ${scanResult.riskLevel}`, 14, currentY);
      currentY += 12;
      
      doc.setFontSize(14);
      doc.text("Executive Summary", 14, currentY);
      currentY += 8;
      doc.setFontSize(10);
      const splitSummary = doc.splitTextToSize(scanResult.summary, 180);
      doc.text(splitSummary, 14, currentY);
      
      let y = currentY + (splitSummary.length * 5) + 10;
      
      doc.setFontSize(14);
      doc.text("Detected Threats", 14, y);
      y += 8;
      
      if (scanResult.threats.length === 0) {
        doc.setFontSize(10);
        doc.text("No immediate threats detected.", 14, y);
        y += 10;
      } else {
        scanResult.threats.forEach((threat, idx) => {
          if (y > 270) {
            doc.addPage();
            y = 20;
          }
          doc.setFontSize(11);
          doc.text(`${idx + 1}. ${threat.type} (${threat.severity} Risk)`, 14, y);
          y += 6;
          if (threat.location) {
            doc.setFontSize(9);
            doc.text(`Location: ${threat.location}`, 14, y);
            y += 5;
          }
          doc.setFontSize(10);
          const splitDesc = doc.splitTextToSize(threat.description, 180);
          doc.text(splitDesc, 14, y);
          y += (splitDesc.length * 5) + 2;
          
          if (threat.impact) {
            doc.setFontSize(9);
            doc.text("Impact:", 14, y);
            y += 4;
            const splitImpact = doc.splitTextToSize(threat.impact, 175);
            doc.text(splitImpact, 18, y);
            y += (splitImpact.length * 5) + 2;
          }
          
          if (threat.exploitationMethods) {
            doc.setFontSize(9);
            doc.text("Exploitation Methods:", 14, y);
            y += 4;
            const splitExploit = doc.splitTextToSize(threat.exploitationMethods, 175);
            doc.text(splitExploit, 18, y);
            y += (splitExploit.length * 5) + 2;
          }
          y += 3;
        });
      }
      
      if (y > 250) {
        doc.addPage();
        y = 20;
      }
      
      doc.setFontSize(14);
      doc.text("Recommendations", 14, y);
      y += 8;
      doc.setFontSize(10);
      scanResult.recommendations.forEach((rec, idx) => {
        if (y > 280) {
          doc.addPage();
          y = 20;
        }
        const splitRec = doc.splitTextToSize(`${idx + 1}. ${rec}`, 180);
        doc.text(splitRec, 14, y);
        y += (splitRec.length * 5) + 2;
      });
      
      doc.save("websec_scan_report.pdf");
    } catch (err) {
      console.error("Failed to generate PDF:", err);
      setError("Failed to generate PDF report.");
    }
  };

  return (
    <div className="min-h-screen p-4 md:p-8 flex flex-col items-center relative">
      <div className="absolute top-4 right-4 z-50">
        {user ? (
          <div className="flex items-center gap-4">
            <span className="text-sm text-gray-400 hidden md:inline-block">{user.email}</span>
            <button onClick={logout} className="flex items-center gap-2 px-3 py-1.5 bg-red-500/10 text-red-400 hover:bg-red-500/20 rounded-lg text-sm transition-colors border border-red-500/20">
              <LogOut className="w-4 h-4" /> Logout
            </button>
          </div>
        ) : (
          <button onClick={signInWithGoogle} className="flex items-center gap-2 px-3 py-1.5 bg-blue-500/10 text-blue-400 hover:bg-blue-500/20 rounded-lg text-sm transition-colors border border-blue-500/20">
            <LogIn className="w-4 h-4" /> Login to Save History
          </button>
        )}
      </div>

      <header className="w-full max-w-5xl mb-8 text-center mt-8 md:mt-0">
        <div className="inline-flex items-center justify-center mb-2 relative">
          <div className="absolute inset-0 bg-blue-500/20 blur-[50px] rounded-full"></div>
          <img src="/logo.png" alt="FAJAR ART DEVELOPMENT Logo" className="w-32 h-32 md:w-40 md:h-40 object-contain mix-blend-screen relative z-10 drop-shadow-[0_0_15px_rgba(255,255,255,0.2)]" onError={(e) => {
            // Fallback to Shield icon if logo is not found
            e.currentTarget.style.display = 'none';
            e.currentTarget.parentElement?.classList.add('bg-blue-500/10', 'border', 'border-blue-500/20', 'p-4', 'rounded-2xl');
            const fallback = document.createElement('div');
            fallback.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="text-blue-500 relative z-10"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"></path></svg>';
            e.currentTarget.parentElement?.appendChild(fallback.firstChild as Node);
          }} />
        </div>
        <h1 className="text-4xl md:text-5xl font-bold tracking-tight mb-4">FDA Web Scanner</h1>
        <p className="text-gray-400 max-w-2xl mx-auto">
          Fa devart Web Scanner. Advanced AI-powered security analysis. Detect backdoors, malware, cloaking, and header misconfigurations in seconds.
        </p>
      </header>

      <div className="w-full max-w-5xl flex justify-center mb-8">
        <div className="bg-[#0d0f12] border border-[#2a2f3a] rounded-lg p-1 flex inline-flex">
          <button onClick={() => setActiveTab("scanner")} className={`px-4 py-2 rounded-md text-sm font-medium transition-colors flex items-center gap-2 ${activeTab === "scanner" ? "bg-blue-600 text-white" : "text-gray-400 hover:text-white"}`}>
            <Search className="w-4 h-4" /> Scanner
          </button>
          <button onClick={() => setActiveTab("history")} className={`px-4 py-2 rounded-md text-sm font-medium transition-colors flex items-center gap-2 ${activeTab === "history" ? "bg-blue-600 text-white" : "text-gray-400 hover:text-white"}`}>
            <History className="w-4 h-4" /> History
          </button>
          <button onClick={() => setActiveTab("monitors")} className={`px-4 py-2 rounded-md text-sm font-medium transition-colors flex items-center gap-2 ${activeTab === "monitors" ? "bg-blue-600 text-white" : "text-gray-400 hover:text-white"}`}>
            <Eye className="w-4 h-4" /> Monitored Sites
          </button>
        </div>
      </div>

      <main className="w-full max-w-5xl flex flex-col gap-8">
        {activeTab === "scanner" && (
          <>
            {/* Search Bar */}
            <section className="glass-panel p-2 md:p-4">
          <div className="flex justify-center mb-6 mt-2">
            <div className="bg-[#0d0f12] border border-[#2a2f3a] rounded-lg p-1 flex inline-flex">
              <button
                type="button"
                onClick={() => setScanMode("url")}
                className={`px-4 py-2 rounded-md text-sm font-medium transition-colors flex items-center gap-2 ${scanMode === "url" ? "bg-blue-600 text-white" : "text-gray-400 hover:text-white"}`}
              >
                <Search className="w-4 h-4" /> Scan URL
              </button>
              <button
                type="button"
                onClick={() => setScanMode("file")}
                className={`px-4 py-2 rounded-md text-sm font-medium transition-colors flex items-center gap-2 ${scanMode === "file" ? "bg-blue-600 text-white" : "text-gray-400 hover:text-white"}`}
              >
                <FileCode className="w-4 h-4" /> Scan Files
              </button>
              <button
                type="button"
                onClick={() => setScanMode("folder")}
                className={`px-4 py-2 rounded-md text-sm font-medium transition-colors flex items-center gap-2 ${scanMode === "folder" ? "bg-blue-600 text-white" : "text-gray-400 hover:text-white"}`}
              >
                <UploadCloud className="w-4 h-4" /> Scan Folder
              </button>
            </div>
          </div>

          <form onSubmit={handleScan} className="flex flex-col gap-4">
            <div className="flex flex-col md:flex-row gap-4">
              {scanMode === "url" ? (
                <div className="relative flex-1">
                  <div className="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none">
                    <Search className="h-5 w-5 text-gray-500" />
                  </div>
                  <input
                    type="text"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="Enter website URL (e.g., example.com)"
                    className="w-full pl-12 pr-4 py-4 bg-[#0d0f12] border border-[#2a2f3a] rounded-xl text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-blue-500/50 focus:border-blue-500 transition-all font-mono"
                    disabled={isScanning}
                  />
                </div>
              ) : (
                <div className="relative flex-1 flex items-center">
                  <label className="w-full flex flex-col items-center px-4 py-6 bg-[#0d0f12] text-blue-500 rounded-xl shadow-lg tracking-wide uppercase border border-blue-500/50 cursor-pointer hover:bg-blue-500/10 transition-colors">
                    <UploadCloud className="w-8 h-8" />
                    <span className="mt-2 text-base leading-normal text-gray-300">
                      {selectedFiles.length > 0 ? `${selectedFiles.length} ${scanMode === "folder" ? "files in folder" : "files"} selected` : scanMode === "folder" ? "Select folder to scan" : "Select source code files"}
                    </span>
                    <input 
                      type='file' 
                      multiple={scanMode === "file"} 
                      {...(scanMode === "folder" ? { webkitdirectory: "", directory: "" } as any : {})}
                      className="hidden" 
                      onChange={handleFileChange} 
                      disabled={isScanning} 
                      accept=".html,.php,.js,.ts,.json,.xml,.txt,.htaccess,.env,.css,.sql" 
                    />
                  </label>
                </div>
              )}
              
              <button
                type="submit"
                disabled={isScanning || (scanMode === "url" ? !url : selectedFiles.length === 0)}
                className="px-8 py-4 bg-blue-600 hover:bg-blue-700 disabled:bg-blue-600/50 disabled:cursor-not-allowed text-white rounded-xl font-medium transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
              >
                {isScanning ? (
                  <>
                    <Activity className="w-5 h-5 animate-pulse" />
                    Scanning...
                  </>
                ) : (
                  <>
                    <Shield className="w-5 h-5" />
                    Scan Now
                  </>
                )}
              </button>
            </div>
            
            {/* Advanced Options Toggle */}
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setShowAdvanced(!showAdvanced)}
                className="text-sm text-gray-400 hover:text-blue-400 flex items-center gap-1.5 transition-colors"
              >
                <Sliders className="w-4 h-4" />
                {showAdvanced ? "Hide Advanced Options" : "Show Advanced Options"}
              </button>
            </div>

            {/* Advanced Options Panel */}
            <AnimatePresence>
              {showAdvanced && (
                <motion.div
                  initial={{ height: 0, opacity: 0 }}
                  animate={{ height: "auto", opacity: 1 }}
                  exit={{ height: 0, opacity: 0 }}
                  className="overflow-hidden"
                >
                  <div className="pt-4 mt-2 border-t border-[#2a2f3a] grid grid-cols-1 md:grid-cols-3 gap-6">
                    {/* Scan Depth */}
                    <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">Scan Depth</label>
                      <select
                        value={scanOptions.scanDepth}
                        onChange={(e) => setScanOptions({ ...scanOptions, scanDepth: e.target.value as any })}
                        className="w-full bg-[#0d0f12] border border-[#2a2f3a] rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500"
                        disabled={isScanning}
                      >
                        <option value="Single Page">Single Page (Fast)</option>
                        <option value="Shallow">Shallow (Check Links)</option>
                        <option value="Deep">Deep (Simulated Crawl)</option>
                      </select>
                      <p className="text-xs text-gray-500 mt-1">Determines how aggressively the AI infers vulnerabilities in linked pages.</p>
                    </div>

                    {/* Vulnerability Checks */}
                    <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">Specific Checks</label>
                      <div className="space-y-2">
                        {Object.entries(scanOptions.checks).map(([key, value]) => (
                          <label key={key} className="flex items-center gap-2 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={value}
                              onChange={(e) => setScanOptions({
                                ...scanOptions,
                                checks: { ...scanOptions.checks, [key]: e.target.checked }
                              })}
                              disabled={isScanning}
                              className="rounded border-gray-600 bg-[#0d0f12] text-blue-500 focus:ring-blue-500 focus:ring-offset-[#0d0f12]"
                            />
                            <span className="text-sm text-gray-400 capitalize">{key === 'sqli' ? 'SQL Injection' : key === 'xss' ? 'Cross-Site Scripting' : key}</span>
                          </label>
                        ))}
                      </div>
                    </div>

                    {/* Exclude File Types */}
                    <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">Exclude File Types</label>
                      <input
                        type="text"
                        value={scanOptions.excludeTypes}
                        onChange={(e) => setScanOptions({ ...scanOptions, excludeTypes: e.target.value })}
                        placeholder=".jpg, .png, .css"
                        className="w-full bg-[#0d0f12] border border-[#2a2f3a] rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500"
                        disabled={isScanning}
                      />
                      <p className="text-xs text-gray-500 mt-1">Comma-separated list of extensions to ignore during analysis.</p>
                    </div>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </form>
        </section>

        {/* Status / Error */}
        <AnimatePresence mode="wait">
          {isScanning && (
            <motion.div
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              className="glass-panel p-8 text-center flex flex-col items-center justify-center gap-4"
            >
              <div className="relative">
                <div className="w-16 h-16 border-4 border-blue-500/20 border-t-blue-500 rounded-full animate-spin"></div>
                <Shield className="w-6 h-6 text-blue-500 absolute top-1/2 left-1/2 transform -translate-x-1/2 -translate-y-1/2" />
              </div>
              <div>
                <h3 className="text-lg font-medium text-white mb-1">Analysis in Progress</h3>
                <p className="text-sm text-gray-400 font-mono">{scanStep}</p>
              </div>
            </motion.div>
          )}

          {error && (
            <motion.div
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              className="glass-panel p-6 border-red-500/30 bg-red-500/5 flex items-start gap-4"
            >
              <AlertTriangle className="w-6 h-6 text-red-500 flex-shrink-0 mt-1" />
              <div>
                <h3 className="text-lg font-medium text-red-500 mb-1">Scan Failed</h3>
                <p className="text-gray-300">{error}</p>
              </div>
            </motion.div>
          )}

          {scanResult && !isScanning && (
            <motion.div
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              className="flex flex-col gap-6"
            >
              {/* Action Bar */}
              <div className="flex flex-col sm:flex-row justify-between items-center gap-4 bg-[#0d0f12] border border-[#2a2f3a] rounded-xl p-4">
                <div>
                  <h2 className="text-lg font-semibold text-gray-200">
                    Scan Results for <span className="text-blue-400">{scanMode === "url" ? url : `${selectedFiles.length} uploaded files`}</span>
                  </h2>
                  <div className="flex flex-col sm:flex-row sm:items-center gap-2 sm:gap-4 mt-1">
                    {scanMode === "url" && ipAddress && (
                      <p className="text-sm text-gray-500 flex items-center gap-1">
                        <Server className="w-3 h-3" /> IP Address: <span className="font-mono text-gray-400">{ipAddress}</span>
                      </p>
                    )}
                    {scanResult.scanDate && (
                      <p className="text-sm text-gray-500 flex items-center gap-1">
                        <Activity className="w-3 h-3" /> Scanned at: <span className="text-gray-400">{new Date(scanResult.scanDate).toLocaleString()}</span>
                      </p>
                    )}
                  </div>
                </div>
                <div className="flex gap-3">
                  <button
                    onClick={downloadJSON}
                    className="px-4 py-2 bg-[#15181e] hover:bg-[#1a1d24] border border-[#2a2f3a] text-gray-300 rounded-lg text-sm font-medium transition-colors flex items-center gap-2"
                  >
                    <Download className="w-4 h-4" /> JSON
                  </button>
                  <button
                    onClick={downloadPDF}
                    className="px-4 py-2 bg-blue-600/10 hover:bg-blue-600/20 border border-blue-500/30 text-blue-400 rounded-lg text-sm font-medium transition-colors flex items-center gap-2"
                  >
                    <Download className="w-4 h-4" /> PDF Report
                  </button>
                </div>
              </div>

              {/* Score Overview */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div className={`glass-panel p-6 flex flex-col items-center justify-center text-center border ${getRiskBg(scanResult.riskLevel)}`}>
                  {getRiskIcon(scanResult.riskLevel)}
                  <div className="mt-4 text-5xl font-bold font-mono tracking-tighter">
                    {scanResult.riskScore}<span className="text-2xl text-gray-500">/100</span>
                  </div>
                  <div className={`mt-2 text-lg font-medium uppercase tracking-widest ${getRiskColor(scanResult.riskLevel)}`}>
                    {scanResult.riskLevel} Risk
                  </div>
                </div>
                <div className="glass-panel p-6 md:col-span-2 flex flex-col justify-center">
                  <h3 className="text-xl font-semibold mb-3 flex items-center gap-2">
                    <Info className="w-5 h-5 text-blue-400" />
                    Executive Summary
                  </h3>
                  <p className="text-gray-300 leading-relaxed">
                    {scanResult.summary}
                  </p>
                </div>
              </div>

              {/* Threats */}
              <div className="glass-panel overflow-hidden">
                <button 
                  onClick={() => setShowThreats(!showThreats)}
                  className="w-full p-6 flex items-center justify-between bg-transparent hover:bg-white/5 transition-colors text-left"
                >
                  <h3 className="text-xl font-semibold flex items-center gap-2">
                    <AlertTriangle className="w-5 h-5 text-orange-400" />
                    Detected Threats ({scanResult.threats.length})
                  </h3>
                  {showThreats ? <ChevronUp className="w-5 h-5 text-gray-400" /> : <ChevronDown className="w-5 h-5 text-gray-400" />}
                </button>
                
                <AnimatePresence>
                  {showThreats && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: "auto", opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      className="overflow-hidden"
                    >
                      <div className="p-6 pt-0 border-t border-[#2a2f3a]">
                        {scanResult.threats.length === 0 ? (
                          <div className="flex flex-col items-center justify-center py-8 text-gray-500">
                            <CheckCircle className="w-12 h-12 text-green-500/50 mb-3" />
                            <p>No immediate threats detected in the HTML source.</p>
                          </div>
                        ) : (
                          <div className="grid gap-4 mt-4">
                            {Object.entries(
                              scanResult.threats.reduce((acc: Record<string, Threat[]>, threat: Threat) => {
                                if (!acc[threat.type]) acc[threat.type] = [];
                                acc[threat.type].push(threat);
                                return acc;
                              }, {})
                            ).map(([type, threats]) => (
                              <ThreatGroup 
                                key={type} 
                                type={type} 
                                threats={threats as Threat[]} 
                                getRiskBg={getRiskBg} 
                                getRiskColor={getRiskColor} 
                              />
                            ))}
                          </div>
                        )}
                        
                        {scanResult.threats.length > 0 && !remediationScripts && (
                          <div className="mt-6 flex justify-center">
                            <button
                              onClick={handleGenerateScripts}
                              disabled={isGeneratingScripts}
                              className="px-6 py-3 bg-orange-500/10 hover:bg-orange-500/20 border border-orange-500/30 text-orange-400 rounded-lg font-medium transition-colors flex items-center justify-center gap-2"
                            >
                              {isGeneratingScripts ? (
                                <>
                                  <Activity className="w-4 h-4 animate-pulse" />
                                  Generating Fix Scripts...
                                </>
                              ) : (
                                <>
                                  <Wrench className="w-4 h-4" />
                                  Generate Auto-Fix Scripts
                                </>
                              )}
                            </button>
                          </div>
                        )}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>

              {/* Auto-Fix Scripts Section */}
              <AnimatePresence>
                {remediationScripts && (
                  <motion.div
                    initial={{ opacity: 0, y: 20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className="glass-panel overflow-hidden border-orange-500/30"
                  >
                    <button 
                      onClick={() => setShowRemediation(!showRemediation)}
                      className="w-full p-6 flex items-center justify-between bg-orange-500/5 hover:bg-orange-500/10 transition-colors text-left"
                    >
                      <h3 className="text-xl font-semibold flex items-center gap-2 text-orange-400">
                        <Wrench className="w-5 h-5" />
                        Remediation & Auto-Fix Scripts
                      </h3>
                      {showRemediation ? <ChevronUp className="w-5 h-5 text-gray-400" /> : <ChevronDown className="w-5 h-5 text-gray-400" />}
                    </button>
                    
                    <AnimatePresence>
                      {showRemediation && (
                        <motion.div
                          initial={{ height: 0, opacity: 0 }}
                          animate={{ height: "auto", opacity: 1 }}
                          exit={{ height: 0, opacity: 0 }}
                          className="overflow-hidden"
                        >
                          <div className="p-6 pt-0 border-t border-[#2a2f3a]">
                            <p className="text-sm text-gray-400 mt-4 mb-6">
                              The following scripts have been generated based on the detected threats. Please review them carefully before executing on your server.
                            </p>
                            <div className="grid gap-6">
                              {remediationScripts.map((script, idx) => (
                                <div key={idx} className="bg-[#0d0f12] border border-[#2a2f3a] rounded-lg overflow-hidden">
                                  <div className="bg-[#15181e] px-4 py-3 border-b border-[#2a2f3a] flex items-center justify-between">
                                    <div className="flex items-center gap-3">
                                      <span className="text-xs font-bold uppercase tracking-wider text-blue-400 bg-blue-500/10 px-2 py-1 rounded">
                                        {script.language}
                                      </span>
                                      <span className="font-semibold text-gray-200">{script.title}</span>
                                    </div>
                                    <button
                                      onClick={() => copyToClipboard(script.code, idx)}
                                      className="text-gray-400 hover:text-white transition-colors p-1"
                                      title="Copy code"
                                    >
                                      {copiedIndex === idx ? <Check className="w-4 h-4 text-green-500" /> : <Copy className="w-4 h-4" />}
                                    </button>
                                  </div>
                                  <div className="p-4">
                                    <p className="text-sm text-gray-400 mb-4">{script.description}</p>
                                    <div className="relative">
                                      <pre className="bg-[#0a0c0f] p-4 rounded border border-[#2a2f3a] overflow-x-auto">
                                        <code className="text-sm font-mono text-gray-300">
                                          {script.code}
                                        </code>
                                      </pre>
                                    </div>
                                  </div>
                                </div>
                              ))}
                            </div>
                          </div>
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </motion.div>
                )}
              </AnimatePresence>

              {/* Header Analysis & Recommendations */}
              <div className={`grid grid-cols-1 ${scanMode === "url" ? "md:grid-cols-2" : ""} gap-6`}>
                {scanMode === "url" && (
                  <div className="glass-panel overflow-hidden">
                    <button 
                      onClick={() => setShowHeaders(!showHeaders)}
                      className="w-full p-6 flex items-center justify-between bg-transparent hover:bg-white/5 transition-colors text-left"
                    >
                      <h3 className="text-xl font-semibold flex items-center gap-2">
                        <Server className="w-5 h-5 text-blue-400" />
                        Header Analysis
                      </h3>
                      {showHeaders ? <ChevronUp className="w-5 h-5 text-gray-400" /> : <ChevronDown className="w-5 h-5 text-gray-400" />}
                    </button>
                    
                    <AnimatePresence>
                      {showHeaders && (
                        <motion.div
                          initial={{ height: 0, opacity: 0 }}
                          animate={{ height: "auto", opacity: 1 }}
                          exit={{ height: 0, opacity: 0 }}
                          className="overflow-hidden"
                        >
                          <div className="p-6 pt-0 border-t border-[#2a2f3a]">
                            <div className="space-y-6 mt-4">
                              <div>
                                <h4 className="text-sm font-medium text-gray-400 uppercase tracking-wider mb-3">Missing Security Headers</h4>
                                {scanResult.headerAnalysis.missingHeaders.length === 0 ? (
                                  <p className="text-sm text-green-500 flex items-center gap-2"><CheckCircle className="w-4 h-4" /> All essential headers present</p>
                                ) : (
                                  <ul className="space-y-2">
                                    {scanResult.headerAnalysis.missingHeaders.map((header, i) => (
                                      <li key={i} className="text-sm text-red-400 flex items-center gap-2">
                                        <span className="w-1.5 h-1.5 rounded-full bg-red-500"></span>
                                        <span className="font-mono">{header}</span>
                                      </li>
                                    ))}
                                  </ul>
                                )}
                              </div>

                              <div>
                                <h4 className="text-sm font-medium text-gray-400 uppercase tracking-wider mb-3">Present Headers</h4>
                                <ul className="space-y-2">
                                  {scanResult.headerAnalysis.presentHeaders.map((header, i) => (
                                    <li key={i} className="text-sm text-green-400 flex items-center gap-2">
                                      <span className="w-1.5 h-1.5 rounded-full bg-green-500"></span>
                                      <span className="font-mono">{header}</span>
                                    </li>
                                  ))}
                                </ul>
                              </div>
                            </div>
                          </div>
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </div>
                )}

                {/* Recommendations */}
                <div className="glass-panel overflow-hidden">
                  <button 
                    onClick={() => setShowRecommendations(!showRecommendations)}
                    className="w-full p-6 flex items-center justify-between bg-transparent hover:bg-white/5 transition-colors text-left"
                  >
                    <h3 className="text-xl font-semibold flex items-center gap-2">
                      <ShieldCheck className="w-5 h-5 text-green-400" />
                      Recommendations
                    </h3>
                    {showRecommendations ? <ChevronUp className="w-5 h-5 text-gray-400" /> : <ChevronDown className="w-5 h-5 text-gray-400" />}
                  </button>
                  
                  <AnimatePresence>
                    {showRecommendations && (
                      <motion.div
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: "auto", opacity: 1 }}
                        exit={{ height: 0, opacity: 0 }}
                        className="overflow-hidden"
                      >
                        <div className="p-6 pt-0 border-t border-[#2a2f3a]">
                          <ul className="space-y-4 mt-4">
                            {scanResult.recommendations.map((rec, i) => (
                              <li key={i} className="flex items-start gap-3">
                                <div className="mt-0.5 bg-blue-500/20 text-blue-400 rounded-full w-5 h-5 flex items-center justify-center text-xs font-bold flex-shrink-0">
                                  {i + 1}
                                </div>
                                <p className="text-sm text-gray-300 leading-relaxed">{rec}</p>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
        </>
        )}

        {activeTab === "history" && (
          <div className="glass-panel p-6">
            <h2 className="text-2xl font-bold mb-6 flex items-center gap-2"><History className="w-6 h-6 text-blue-500" /> Scan History</h2>
            {!user ? (
              <div className="text-center p-8 text-gray-400">
                <LogIn className="w-12 h-12 mx-auto mb-4 opacity-50" />
                <p>Please login to view your scan history.</p>
              </div>
            ) : scanHistory.length === 0 ? (
              <div className="text-center p-8 text-gray-400">
                <p>No scan history found.</p>
              </div>
            ) : (
              <div className="space-y-4">
                {scanHistory.map((scan) => (
                  <div key={scan.id} className="bg-[#1a1d24] border border-[#2a2f3a] rounded-xl p-4 flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
                    <div>
                      <h3 className="font-medium text-white break-all">{scan.url}</h3>
                      <p className="text-sm text-gray-400">{new Date(scan.scanDate).toLocaleString()}</p>
                    </div>
                    <div className="flex items-center gap-4">
                      <div className={`px-3 py-1 rounded-full text-xs font-bold ${
                        scan.riskLevel === "Low" ? "bg-green-500/10 text-green-500 border border-green-500/20" :
                        scan.riskLevel === "Medium" ? "bg-yellow-500/10 text-yellow-500 border border-yellow-500/20" :
                        scan.riskLevel === "High" ? "bg-orange-500/10 text-orange-500 border border-orange-500/20" :
                        "bg-red-500/10 text-red-500 border border-red-500/20"
                      }`}>
                        {scan.riskLevel} Risk ({scan.riskScore}/100)
                      </div>
                      <button 
                        onClick={() => {
                          setScanResult(scan);
                          setActiveTab("scanner");
                        }}
                        className="px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-md text-sm transition-colors"
                      >
                        View Details
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === "monitors" && (
          <div className="glass-panel p-6">
            <h2 className="text-2xl font-bold mb-6 flex items-center gap-2"><Eye className="w-6 h-6 text-blue-500" /> Monitored Sites</h2>
            {!user ? (
              <div className="text-center p-8 text-gray-400">
                <LogIn className="w-12 h-12 mx-auto mb-4 opacity-50" />
                <p>Please login to configure real-time monitoring.</p>
              </div>
            ) : (
              <div>
                <form onSubmit={async (e) => {
                  e.preventDefault();
                  const form = e.target as HTMLFormElement;
                  const input = form.elements.namedItem("monitorUrl") as HTMLInputElement;
                  if (input.value) {
                    try {
                      await addDoc(collection(db, "monitors"), {
                        userId: user.uid,
                        url: input.value,
                        createdAt: new Date().toISOString(),
                        status: "active"
                      });
                      input.value = "";
                    } catch (err) {
                      console.error("Failed to add monitor", err);
                    }
                  }
                }} className="flex gap-2 mb-8">
                  <input type="url" name="monitorUrl" placeholder="https://example.com" required className="flex-1 bg-[#0d0f12] border border-[#2a2f3a] rounded-lg px-4 py-2 text-white focus:outline-none focus:border-blue-500" />
                  <button type="submit" className="bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded-lg font-medium transition-colors">Add Monitor</button>
                </form>

                {monitors.length === 0 ? (
                  <div className="text-center p-8 text-gray-400">
                    <p>No sites are currently being monitored.</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {monitors.map((monitor) => (
                      <div key={monitor.id} className="bg-[#1a1d24] border border-[#2a2f3a] rounded-xl p-4 flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
                        <div>
                          <h3 className="font-medium text-white break-all">{monitor.url}</h3>
                          <p className="text-sm text-gray-400">Added: {new Date(monitor.createdAt).toLocaleString()}</p>
                          {monitor.lastScanDate && (
                            <p className="text-sm text-gray-400">Last Scan: {new Date(monitor.lastScanDate).toLocaleString()}</p>
                          )}
                        </div>
                        <div className="flex items-center gap-4">
                          <span className={`px-2 py-1 rounded text-xs font-medium ${monitor.status === 'active' ? 'bg-green-500/10 text-green-500' : 'bg-gray-500/10 text-gray-400'}`}>
                            {monitor.status.toUpperCase()}
                          </span>
                          <button 
                            onClick={() => {
                              setUrl(monitor.url);
                              setScanMode("url");
                              setActiveTab("scanner");
                            }}
                            className="px-3 py-1.5 bg-blue-500/10 hover:bg-blue-500/20 text-blue-400 rounded-md text-sm transition-colors border border-blue-500/20"
                          >
                            Scan Now
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
