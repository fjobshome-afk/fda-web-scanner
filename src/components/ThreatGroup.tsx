import React, { useState } from "react";
import { ChevronDown, ChevronUp, Search, AlertCircle } from "lucide-react";
import { motion, AnimatePresence } from "motion/react";
import { Threat } from "../types";

interface ThreatGroupProps {
  key?: string;
  type: string;
  threats: Threat[];
  getRiskBg: (level: string) => string;
  getRiskColor: (level: string) => string;
}

export function ThreatGroup({ type, threats, getRiskBg, getRiskColor }: ThreatGroupProps) {
  const [isOpen, setIsOpen] = useState(true);
  const [expandedThreats, setExpandedThreats] = useState<Record<number, boolean>>({});

  const toggleThreat = (idx: number) => {
    setExpandedThreats(prev => ({ ...prev, [idx]: !prev[idx] }));
  };

  // Find the highest severity in this group to color the header
  const severityOrder = { "Critical": 4, "High": 3, "Medium": 2, "Low": 1 };
  const maxSeverity = threats.reduce((max, threat) => {
    return severityOrder[threat.severity] > severityOrder[max] ? threat.severity : max;
  }, "Low" as Threat["severity"]);

  return (
    <div className="bg-[#0d0f12] border border-[#2a2f3a] rounded-lg overflow-hidden">
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="w-full p-4 flex items-center justify-between bg-[#15181e] hover:bg-[#1a1d24] transition-colors text-left border-b border-[#2a2f3a]"
      >
        <div className="flex items-center gap-3">
          <span className={`px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider ${getRiskBg(maxSeverity)} ${getRiskColor(maxSeverity)}`}>
            {threats.length} {threats.length === 1 ? "Issue" : "Issues"}
          </span>
          <span className="font-semibold text-white text-lg">{type}</span>
        </div>
        {isOpen ? <ChevronUp className="w-5 h-5 text-gray-400" /> : <ChevronDown className="w-5 h-5 text-gray-400" />}
      </button>

      <AnimatePresence>
        {isOpen && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden"
          >
            <div className="p-4 grid gap-4">
              {threats.map((threat, idx) => {
                const isExpanded = !!expandedThreats[idx];
                return (
                  <div key={idx} className="bg-[#15181e] border border-[#2a2f3a] rounded-lg overflow-hidden transition-all duration-200 hover:border-blue-500/30">
                    <button 
                      onClick={() => toggleThreat(idx)}
                      className="w-full p-4 flex items-start justify-between text-left focus:outline-none"
                    >
                      <div className="flex-1">
                        <div className="flex items-center gap-3 mb-2">
                          <span className={`px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider ${getRiskBg(threat.severity)} ${getRiskColor(threat.severity)}`}>
                            {threat.severity}
                          </span>
                          <span className="font-semibold text-gray-200 flex items-center gap-2">
                            <AlertCircle className="w-4 h-4 text-gray-400" />
                            {threat.type} Detection
                          </span>
                        </div>
                        <p className="text-sm text-gray-400 line-clamp-2">{threat.description}</p>
                      </div>
                      <div className="ml-4 mt-1">
                        {isExpanded ? <ChevronUp className="w-5 h-5 text-gray-500" /> : <ChevronDown className="w-5 h-5 text-gray-500" />}
                      </div>
                    </button>

                    <AnimatePresence>
                      {isExpanded && (
                        <motion.div
                          initial={{ height: 0, opacity: 0 }}
                          animate={{ height: "auto", opacity: 1 }}
                          exit={{ height: 0, opacity: 0 }}
                          className="overflow-hidden"
                        >
                          <div className="p-4 pt-0 border-t border-[#2a2f3a]/50 mt-2">
                            {threat.location && (
                              <p className="text-xs text-gray-500 mb-4 mt-4 flex items-center gap-1">
                                <Search className="w-3 h-3" /> Location: <span className="font-mono bg-black/30 px-2 py-1 rounded">{threat.location}</span>
                              </p>
                            )}
                            
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4 mt-4">
                              {threat.impact && (
                                <div className="bg-[#0d0f12] p-3 rounded border border-[#2a2f3a]">
                                  <h4 className="text-xs font-semibold text-gray-300 mb-1 uppercase tracking-wider">Potential Impact</h4>
                                  <p className="text-sm text-gray-400">{threat.impact}</p>
                                </div>
                              )}
                              {threat.exploitationMethods && (
                                <div className="bg-[#0d0f12] p-3 rounded border border-[#2a2f3a]">
                                  <h4 className="text-xs font-semibold text-gray-300 mb-1 uppercase tracking-wider">Exploitation Methods</h4>
                                  <p className="text-sm text-gray-400">{threat.exploitationMethods}</p>
                                </div>
                              )}
                            </div>

                            {threat.evidence && (
                              <div className="bg-[#0d0f12] p-3 rounded border border-[#2a2f3a] overflow-x-auto">
                                <h4 className="text-xs font-semibold text-gray-300 mb-2 uppercase tracking-wider">Evidence Snippet</h4>
                                <code className="text-xs font-mono text-red-400 whitespace-pre">
                                  {threat.evidence}
                                </code>
                              </div>
                            )}
                          </div>
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </div>
                );
              })}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
