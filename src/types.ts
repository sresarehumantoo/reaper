export type FindingType =
  | 'unreachable'
  | 'unused-import'
  | 'unused-variable'
  | 'unused-function'
  | 'unused-export'
  // Phase 2 — malware-focused
  | 'dead-branch'
  | 'eval-usage'
  | 'dynamic-execution'
  | 'obfuscation-pattern';

export type Confidence = 'high' | 'medium' | 'low';

export interface Finding {
  type: FindingType;
  file: string;
  line: number;
  column: number;
  endLine?: number;
  message: string;
  confidence: Confidence;
  // For a script extracted from an HTML page: which script within the page
  // (e.g. "script-0", "data-uri-1"). `file`/`line` already point at the page.
  originTag?: string;
}

export interface AnalyzerOptions {
  unusedImports: boolean;
  unusedVars: boolean;
  unreachable: boolean;
  deadBranches: boolean;
  obfuscation: boolean;
}

export interface ReaperResult {
  findings: Finding[];
  filesScanned: number;
  duration: number;
}
