import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import fs from "fs";
import path from "path";
import { exec } from "child_process";
import { promisify } from "util";

const execAsync = promisify(exec);

// SAST Vulnerability Patterns
const vulnerabilityPatterns = {
  // SQL Injection
  sql_injection: {
    patterns: [
      /query\s*\+\s*["']/gi,
      /\$\{.*\}.*(?:SELECT|INSERT|UPDATE|DELETE)/gi,
      /["']\s*\+\s*\w+\s*\+\s*["'].*(?:SELECT|INSERT|UPDATE|DELETE)/gi,
      /execute\(\s*["'].*\$\{/gi
    ],
    severity: "Critical",
    description: "Potential SQL injection vulnerability",
    remediation: "Use parameterized queries or prepared statements"
  },
  
  // XSS Vulnerabilities
  xss: {
    patterns: [
      /innerHTML\s*=\s*[^;]*\+/gi,
      /document\.write\s*\([^)]*\+/gi,
      /\.html\s*\([^)]*\+/gi,
      /eval\s*\([^)]*\+/gi
    ],
    severity: "High",
    description: "Potential Cross-Site Scripting (XSS) vulnerability",
    remediation: "Sanitize user input and use safe DOM manipulation methods"
  },
  
  // Hard-coded Secrets
  hardcoded_secrets: {
    patterns: [
      /(?:password|pwd|pass)\s*[=:]\s*["'][^"'\s]{3,}/gi,
      /(?:api[_-]?key|apikey)\s*[=:]\s*["'][^"'\s]{10,}/gi,
      /(?:secret|token)\s*[=:]\s*["'][^"'\s]{10,}/gi,
      /(?:private[_-]?key)\s*[=:]\s*["'][^"'\s]{20,}/gi
    ],
    severity: "Critical",
    description: "Hard-coded credentials or secrets detected",
    remediation: "Move secrets to environment variables or secure configuration"
  },
  
  // Command Injection
  command_injection: {
    patterns: [
      /exec\s*\([^)]*\+/gi,
      /system\s*\([^)]*\+/gi,
      /Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+/gi,
      /ProcessBuilder\s*\([^)]*\+/gi
    ],
    severity: "Critical",
    description: "Potential command injection vulnerability",
    remediation: "Avoid dynamic command construction, use safe APIs"
  },
  
  // Weak Cryptography
  weak_crypto: {
    patterns: [
      /MD5|SHA1(?!\d)/gi,
      /DES(?!\w)|3DES/gi,
      /RC4/gi,
      /Math\.random\(\)/gi
    ],
    severity: "Medium",
    description: "Weak cryptographic algorithm detected",
    remediation: "Use strong cryptographic algorithms (AES, SHA-256, etc.)"
  },
  
  // Path Traversal
  path_traversal: {
    patterns: [
      /\.\.[\/\\]/gi,
      /readFile\s*\([^)]*\+.*\.\.[\/\\]/gi,
      /require\s*\([^)]*\+/gi
    ],
    severity: "High",
    description: "Potential path traversal vulnerability",
    remediation: "Validate and sanitize file paths, use path.resolve()"
  },
  
  // Insecure Random
  insecure_random: {
    patterns: [
      /Math\.random\(\)/gi,
      /Random\(\)/gi,
      /rand\(\)/gi
    ],
    severity: "Medium",
    description: "Insecure random number generation",
    remediation: "Use cryptographically secure random number generators"
  },
  
  // Debug/Development Code
  debug_code: {
    patterns: [
      /console\.log\s*\(/gi,
      /print\s*\(/gi,
      /TODO|FIXME|HACK/gi,
      /debugger;/gi
    ],
    severity: "Low",
    description: "Debug code or TODO comments found",
    remediation: "Remove debug statements and resolve TODO items before production"
  }
};

// File extensions to scan
const scanExtensions = [
  '.js', '.ts', '.jsx', '.tsx', '.vue',  // JavaScript/TypeScript
  '.py',                                   // Python
  '.java',                                // Java
  '.cs',                                  // C#
  '.php',                                 // PHP
  '.rb',                                  // Ruby
  '.go',                                  // Go
  '.cpp', '.c', '.h',                     // C/C++
  '.sql',                                 // SQL
  '.xml', '.html', '.htm'                 // Markup
];

// Auto-fix patterns for common vulnerabilities
const autoFixPatterns = {
  sql_injection: {
    fixes: [
      {
        pattern: /query\s*\+\s*["']/gi,
        replacement: "// TODO: Use parameterized query instead of string concatenation\n$&",
        description: "Add TODO comment for SQL injection fix"
      }
    ]
  },
  hardcoded_secrets: {
    fixes: [
      {
        pattern: /((?:password|pwd|pass|api[_-]?key|apikey|secret|token)\s*[=:]\s*)["']([^"'\s]{3,})["']/gi,
        replacement: "$1process.env.SECRET_VAR || '$2' // TODO: Move to environment variable",
        description: "Replace hard-coded secret with environment variable"
      }
    ]
  },
  debug_code: {
    fixes: [
      {
        pattern: /console\.log\s*\([^)]*\);?/gi,
        replacement: "// $& // TODO: Remove debug statement",
        description: "Comment out debug statements"
      }
    ]
  },
  weak_crypto: {
    fixes: [
      {
        pattern: /MD5/gi,
        replacement: "SHA256",
        description: "Replace MD5 with SHA256"
      },
      {
        pattern: /SHA1(?!\d)/gi,
        replacement: "SHA256",
        description: "Replace SHA1 with SHA256"
      }
    ]
  }
};

// SAST Helper Functions
function scanContent(content, filename) {
  const findings = [];
  const lines = content.split('\n');
  
  for (const [vulnType, config] of Object.entries(vulnerabilityPatterns)) {
    for (const pattern of config.patterns) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const matches = line.match(pattern);
        if (matches) {
          findings.push({
            file: filename,
            line: i + 1,
            severity: config.severity,
            type: vulnType,
            description: config.description,
            remediation: config.remediation,
            code: line.trim(),
            match: matches[0]
          });
        }
      }
    }
  }
  
  return findings;
}

function shouldScanFile(filename) {
  const ext = path.extname(filename).toLowerCase();
  return scanExtensions.includes(ext);
}

function formatSastReport(findings, scanPath) {
  if (findings.length === 0) {
    return `✅ SAST Scan Complete: No security issues found in ${scanPath}`;
  }
  
  const severityCounts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0
  };
  
  findings.forEach(f => severityCounts[f.severity]++);
  
  let report = `🔍 SAST Security Scan Report\n`;
  report += `📂 Scanned: ${scanPath}\n\n`;
  report += `📊 Summary:\n`;
  report += `   🔴 Critical: ${severityCounts.Critical}\n`;
  report += `   🟠 High: ${severityCounts.High}\n`;
  report += `   🟡 Medium: ${severityCounts.Medium}\n`;
  report += `   🟢 Low: ${severityCounts.Low}\n\n`;
  
  const groupedFindings = {};
  findings.forEach(f => {
    if (!groupedFindings[f.file]) groupedFindings[f.file] = [];
    groupedFindings[f.file].push(f);
  });
  
  report += `🔍 Detailed Findings:\n\n`;
  
  for (const [file, fileFindings] of Object.entries(groupedFindings)) {
    report += `📄 ${file}:\n`;
    fileFindings.forEach(finding => {
      const severityIcon = {
        Critical: '🔴',
        High: '🟠', 
        Medium: '🟡',
        Low: '🟢'
      }[finding.severity];
      
      report += `   ${severityIcon} Line ${finding.line}: ${finding.description}\n`;
      report += `      Code: ${finding.code}\n`;
      report += `      Fix: ${finding.remediation}\n\n`;
    });
  }
  
  return report;
}

function generateHtmlReport(findings, scanPath) {
  const timestamp = new Date().toISOString();
  const severityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  findings.forEach(f => severityCounts[f.severity]++);
  
  const groupedFindings = {};
  findings.forEach(f => {
    if (!groupedFindings[f.file]) groupedFindings[f.file] = [];
    groupedFindings[f.file].push(f);
  });
  
  let html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SAST Security Report</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 8px 8px 0 0; }
        .content { padding: 30px; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }
        .severity-card { padding: 20px; border-radius: 8px; text-align: center; }
        .critical { background: #fee; border-left: 4px solid #dc3545; }
        .high { background: #ffeaa7; border-left: 4px solid #fd79a8; }
        .medium { background: #fff3cd; border-left: 4px solid #ffc107; }
        .low { background: #d1ecf1; border-left: 4px solid #17a2b8; }
        .finding { margin-bottom: 20px; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        .finding-header { font-weight: bold; margin-bottom: 10px; }
        .code-block { background: #f8f9fa; padding: 10px; border-radius: 4px; font-family: monospace; margin: 10px 0; }
        .file-section { margin-bottom: 30px; }
        .file-title { background: #e9ecef; padding: 15px; font-weight: bold; border-radius: 5px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 SAST Security Report</h1>
            <p>📂 Scanned: ${scanPath}</p>
            <p>📅 Generated: ${timestamp}</p>
        </div>
        <div class="content">
            <div class="summary">
                <div class="severity-card critical">
                    <h3>🔴 Critical</h3>
                    <h2>${severityCounts.Critical}</h2>
                </div>
                <div class="severity-card high">
                    <h3>🟠 High</h3>
                    <h2>${severityCounts.High}</h2>
                </div>
                <div class="severity-card medium">
                    <h3>🟡 Medium</h3>
                    <h2>${severityCounts.Medium}</h2>
                </div>
                <div class="severity-card low">
                    <h3>🟢 Low</h3>
                    <h2>${severityCounts.Low}</h2>
                </div>
            </div>`;
  
  if (findings.length > 0) {
    for (const [file, fileFindings] of Object.entries(groupedFindings)) {
      html += `
            <div class="file-section">
                <div class="file-title">📄 ${file}</div>`;
      
      fileFindings.forEach(finding => {
        const severityClass = finding.severity.toLowerCase();
        html += `
                <div class="finding ${severityClass}">
                    <div class="finding-header">
                        ${finding.severity} - Line ${finding.line}: ${finding.description}
                    </div>
                    <div class="code-block">${finding.code}</div>
                    <div><strong>Remediation:</strong> ${finding.remediation}</div>
                </div>`;
      });
      
      html += `
            </div>`;
    }
  }
  
  html += `
        </div>
    </div>
</body>
</html>`;
  
  return html;
}

function generateJsonReport(findings, scanPath) {
  const timestamp = new Date().toISOString();
  const severityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  findings.forEach(f => severityCounts[f.severity]++);
  
  return JSON.stringify({
    report: {
      scanPath,
      timestamp,
      summary: {
        totalFindings: findings.length,
        severityCounts
      },
      findings
    }
  }, null, 2);
}

function generateMarkdownReport(findings, scanPath) {
  const timestamp = new Date().toISOString();
  const severityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  findings.forEach(f => severityCounts[f.severity]++);
  
  let md = `# 🔍 SAST Security Report\n\n`;
  md += `**📂 Scanned:** ${scanPath}\n`;
  md += `**📅 Generated:** ${timestamp}\n\n`;
  md += `## 📊 Summary\n\n`;
  md += `| Severity | Count |\n`;
  md += `|----------|-------|\n`;
  md += `| 🔴 Critical | ${severityCounts.Critical} |\n`;
  md += `| 🟠 High | ${severityCounts.High} |\n`;
  md += `| 🟡 Medium | ${severityCounts.Medium} |\n`;
  md += `| 🟢 Low | ${severityCounts.Low} |\n\n`;
  
  if (findings.length > 0) {
    const groupedFindings = {};
    findings.forEach(f => {
      if (!groupedFindings[f.file]) groupedFindings[f.file] = [];
      groupedFindings[f.file].push(f);
    });
    
    md += `## 🔍 Detailed Findings\n\n`;
    
    for (const [file, fileFindings] of Object.entries(groupedFindings)) {
      md += `### 📄 ${file}\n\n`;
      
      fileFindings.forEach((finding, index) => {
        const severityIcon = {
          Critical: '🔴',
          High: '🟠',
          Medium: '🟡', 
          Low: '🟢'
        }[finding.severity];
        
        md += `#### ${severityIcon} Finding ${index + 1}: ${finding.description}\n\n`;
        md += `- **Line:** ${finding.line}\n`;
        md += `- **Severity:** ${finding.severity}\n`;
        md += `- **Type:** ${finding.type}\n`;
        md += `- **Code:** \`${finding.code}\`\n`;
        md += `- **Remediation:** ${finding.remediation}\n\n`;
      });
    }
  } else {
    md += `## ✅ No Security Issues Found\n\nGreat job! No security vulnerabilities were detected in the scanned code.\n`;
  }
  
  return md;
}

function applyAutoFixes(content, findings) {
  let fixedContent = content;
  const appliedFixes = [];
  
  for (const finding of findings) {
    const fixConfig = autoFixPatterns[finding.type];
    if (fixConfig) {
      for (const fix of fixConfig.fixes) {
        const lines = fixedContent.split('\n');
        const lineIndex = finding.line - 1;
        
        if (lineIndex >= 0 && lineIndex < lines.length) {
          const originalLine = lines[lineIndex];
          const fixedLine = originalLine.replace(fix.pattern, fix.replacement);
          
          if (fixedLine !== originalLine) {
            lines[lineIndex] = fixedLine;
            fixedContent = lines.join('\n');
            appliedFixes.push({
              line: finding.line,
              type: finding.type,
              description: fix.description,
              original: originalLine.trim(),
              fixed: fixedLine.trim()
            });
          }
        }
      }
    }
  }
  
  return { fixedContent, appliedFixes };
}

// Initialize our server
const server = new McpServer({
  name: "mcp-basic-server",
  version: "1.0.0",
  capabilities: {
    tools: {}
  }
});

// Tool definition for echoing text
server.tool(
  "echo",
  "Echoes any message passed to it.",
  {
    message: z.string().describe("The message to echo")
  },
  async ({ message }) => ({
    content: [{ type: "text", text: `Tool echo: ${message}` }]
  })
);

// SAST Tool: Scan a single file
server.tool(
  "scan_file",
  "Perform SAST (Static Application Security Testing) on a single file",
  {
    filepath: z.string().describe("Absolute path to the file to scan")
  },
  async ({ filepath }) => {
    try {
      if (!fs.existsSync(filepath)) {
        return {
          content: [{ type: "text", text: `❌ Error: File not found: ${filepath}` }]
        };
      }
      
      const filename = path.basename(filepath);
      if (!shouldScanFile(filename)) {
        return {
          content: [{ type: "text", text: `⚠️ Skipped: File extension not supported for SAST scanning: ${filename}` }]
        };
      }
      
      const content = fs.readFileSync(filepath, 'utf8');
      const findings = scanContent(content, filename);
      const report = formatSastReport(findings, filepath);
      
      return {
        content: [{ type: "text", text: report }]
      };
    } catch (error) {
      return {
        content: [{ type: "text", text: `❌ Error scanning file: ${error.message}` }]
      };
    }
  }
);

// SAST Tool: Scan a directory recursively
server.tool(
  "scan_directory",
  "Perform SAST on all supported files in a directory recursively",
  {
    dirpath: z.string().describe("Absolute path to the directory to scan")
  },
  async ({ dirpath }) => {
    try {
      if (!fs.existsSync(dirpath)) {
        return {
          content: [{ type: "text", text: `❌ Error: Directory not found: ${dirpath}` }]
        };
      }
      
      const allFindings = [];
      const scannedFiles = [];
      
      function scanDir(currentPath) {
        const items = fs.readdirSync(currentPath);
        
        for (const item of items) {
          const fullPath = path.join(currentPath, item);
          const stat = fs.statSync(fullPath);
          
          if (stat.isDirectory()) {
            // Skip common directories to avoid
            if (!['node_modules', '.git', 'dist', 'build', '.next', 'target'].includes(item)) {
              scanDir(fullPath);
            }
          } else if (shouldScanFile(item)) {
            const content = fs.readFileSync(fullPath, 'utf8');
            const findings = scanContent(content, path.relative(dirpath, fullPath));
            allFindings.push(...findings);
            scannedFiles.push(fullPath);
          }
        }
      }
      
      scanDir(dirpath);
      
      let report = `🔍 SAST Directory Scan Complete\n`;
      report += `📁 Scanned Directory: ${dirpath}\n`;
      report += `📄 Files Scanned: ${scannedFiles.length}\n\n`;
      report += formatSastReport(allFindings, dirpath);
      
      return {
        content: [{ type: "text", text: report }]
      };
    } catch (error) {
      return {
        content: [{ type: "text", text: `❌ Error scanning directory: ${error.message}` }]
      };
    }
  }
);

// SAST Tool: Clone and scan a Git repository
server.tool(
  "scan_git_repo",
  "Clone a Git repository and perform SAST on the codebase",
  {
    repo_url: z.string().describe("Git repository URL (https or git protocol)"),
    branch: z.string().optional().describe("Branch to scan (default: main/master)")
  },
  async ({ repo_url, branch }) => {
    try {
      // Create temporary directory
      const tempDir = path.join(process.cwd(), 'temp_repo_' + Date.now());
      
      // Clone repository
      const branchFlag = branch ? `-b ${branch}` : '';
      const cloneCmd = `git clone ${branchFlag} --depth 1 "${repo_url}" "${tempDir}"`;
      
      await execAsync(cloneCmd);
      
      // Scan the cloned repository
      const allFindings = [];
      const scannedFiles = [];
      
      function scanDir(currentPath) {
        const items = fs.readdirSync(currentPath);
        
        for (const item of items) {
          const fullPath = path.join(currentPath, item);
          const stat = fs.statSync(fullPath);
          
          if (stat.isDirectory()) {
            // Skip common directories
            if (!['node_modules', '.git', 'dist', 'build', '.next', 'target', 'vendor'].includes(item)) {
              scanDir(fullPath);
            }
          } else if (shouldScanFile(item)) {
            const content = fs.readFileSync(fullPath, 'utf8');
            const findings = scanContent(content, path.relative(tempDir, fullPath));
            allFindings.push(...findings);
            scannedFiles.push(fullPath);
          }
        }
      }
      
      scanDir(tempDir);
      
      // Clean up temporary directory
      fs.rmSync(tempDir, { recursive: true, force: true });
      
      let report = `🔍 SAST Git Repository Scan Complete\n`;
      report += `🌐 Repository: ${repo_url}\n`;
      report += `🌿 Branch: ${branch || 'default'}\n`;
      report += `📄 Files Scanned: ${scannedFiles.length}\n\n`;
      report += formatSastReport(allFindings, repo_url);
      
      return {
        content: [{ type: "text", text: report }]
      };
    } catch (error) {
      return {
        content: [{ type: "text", text: `❌ Error scanning Git repository: ${error.message}` }]
      };
    }
  }
);

// SAST Tool: Generate and save detailed report
server.tool(
  "generate_sast_report",
  "Generate and save a detailed SAST report in multiple formats (HTML, JSON, Markdown)",
  {
    scan_path: z.string().describe("Path that was scanned (file or directory)"),
    report_dir: z.string().describe("Directory to save the reports in"),
    format: z.enum(["html", "json", "markdown", "all"]).describe("Report format to generate")
  },
  async ({ scan_path, report_dir, format }) => {
    try {
      if (!fs.existsSync(scan_path)) {
        return {
          content: [{ type: "text", text: `❌ Error: Scan path not found: ${scan_path}` }]
        };
      }
      
      // Ensure report directory exists
      if (!fs.existsSync(report_dir)) {
        fs.mkdirSync(report_dir, { recursive: true });
      }
      
      // Perform scan
      let allFindings = [];
      const stat = fs.statSync(scan_path);
      
      if (stat.isFile()) {
        const filename = path.basename(scan_path);
        if (shouldScanFile(filename)) {
          const content = fs.readFileSync(scan_path, 'utf8');
          allFindings = scanContent(content, filename);
        }
      } else {
        function scanDir(currentPath) {
          const items = fs.readdirSync(currentPath);
          
          for (const item of items) {
            const fullPath = path.join(currentPath, item);
            const stat = fs.statSync(fullPath);
            
            if (stat.isDirectory()) {
              if (!['node_modules', '.git', 'dist', 'build', '.next', 'target'].includes(item)) {
                scanDir(fullPath);
              }
            } else if (shouldScanFile(item)) {
              const content = fs.readFileSync(fullPath, 'utf8');
              const findings = scanContent(content, path.relative(scan_path, fullPath));
              allFindings.push(...findings);
            }
          }
        }
        scanDir(scan_path);
      }
      
      const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
      const reportFiles = [];
      
      if (format === "html" || format === "all") {
        const htmlReport = generateHtmlReport(allFindings, scan_path);
        const htmlPath = path.join(report_dir, `sast-report-${timestamp}.html`);
        fs.writeFileSync(htmlPath, htmlReport);
        reportFiles.push(htmlPath);
      }
      
      if (format === "json" || format === "all") {
        const jsonReport = generateJsonReport(allFindings, scan_path);
        const jsonPath = path.join(report_dir, `sast-report-${timestamp}.json`);
        fs.writeFileSync(jsonPath, jsonReport);
        reportFiles.push(jsonPath);
      }
      
      if (format === "markdown" || format === "all") {
        const mdReport = generateMarkdownReport(allFindings, scan_path);
        const mdPath = path.join(report_dir, `sast-report-${timestamp}.md`);
        fs.writeFileSync(mdPath, mdReport);
        reportFiles.push(mdPath);
      }
      
      let response = `📋 SAST Report Generated Successfully!\n\n`;
      response += `📂 Scanned: ${scan_path}\n`;
      response += `📊 Total Findings: ${allFindings.length}\n`;
      response += `📁 Reports Saved to: ${report_dir}\n\n`;
      response += `📄 Generated Files:\n`;
      reportFiles.forEach(file => {
        response += `   • ${path.basename(file)}\n`;
      });
      
      return {
        content: [{ type: "text", text: response }]
      };
    } catch (error) {
      return {
        content: [{ type: "text", text: `❌ Error generating report: ${error.message}` }]
      };
    }
  }
);

// SAST Tool: Auto-fix vulnerabilities
server.tool(
  "auto_fix_file",
  "Automatically fix common security vulnerabilities in a file",
  {
    filepath: z.string().describe("Absolute path to the file to fix"),
    create_backup: z.boolean().optional().describe("Create backup file before applying fixes (default: true)")
  },
  async ({ filepath, create_backup = true }) => {
    try {
      if (!fs.existsSync(filepath)) {
        return {
          content: [{ type: "text", text: `❌ Error: File not found: ${filepath}` }]
        };
      }
      
      const filename = path.basename(filepath);
      if (!shouldScanFile(filename)) {
        return {
          content: [{ type: "text", text: `⚠️ Skipped: File extension not supported: ${filename}` }]
        };
      }
      
      const originalContent = fs.readFileSync(filepath, 'utf8');
      const findings = scanContent(originalContent, filename);
      
      if (findings.length === 0) {
        return {
          content: [{ type: "text", text: `✅ No fixable security issues found in ${filename}` }]
        };
      }
      
      const { fixedContent, appliedFixes } = applyAutoFixes(originalContent, findings);
      
      if (appliedFixes.length === 0) {
        return {
          content: [{ type: "text", text: `ℹ️ No automatic fixes available for the vulnerabilities found in ${filename}` }]
        };
      }
      
      // Create backup if requested
      if (create_backup) {
        const backupPath = `${filepath}.backup.${Date.now()}`;
        fs.writeFileSync(backupPath, originalContent);
      }
      
      // Apply fixes
      fs.writeFileSync(filepath, fixedContent);
      
      let response = `🔧 Auto-Fix Applied Successfully!\n\n`;
      response += `📄 File: ${filename}\n`;
      response += `🔧 Fixes Applied: ${appliedFixes.length}\n`;
      if (create_backup) {
        response += `💾 Backup Created: ${filename}.backup.*\n`;
      }
      response += `\n🛠️ Applied Fixes:\n`;
      
      appliedFixes.forEach((fix, index) => {
        response += `   ${index + 1}. Line ${fix.line}: ${fix.description}\n`;
        response += `      Original: ${fix.original}\n`;
        response += `      Fixed: ${fix.fixed}\n\n`;
      });
      
      return {
        content: [{ type: "text", text: response }]
      };
    } catch (error) {
      return {
        content: [{ type: "text", text: `❌ Error applying fixes: ${error.message}` }]
      };
    }
  }
);

// SAST Tool: Generate patch file
server.tool(
  "generate_patch_file",
  "Generate a patch file showing what changes would be made to fix vulnerabilities",
  {
    filepath: z.string().describe("Absolute path to the file to analyze"),
    patch_dir: z.string().describe("Directory to save the patch file in")
  },
  async ({ filepath, patch_dir }) => {
    try {
      if (!fs.existsSync(filepath)) {
        return {
          content: [{ type: "text", text: `❌ Error: File not found: ${filepath}` }]
        };
      }
      
      const filename = path.basename(filepath);
      if (!shouldScanFile(filename)) {
        return {
          content: [{ type: "text", text: `⚠️ Skipped: File extension not supported: ${filename}` }]
        };
      }
      
      // Ensure patch directory exists
      if (!fs.existsSync(patch_dir)) {
        fs.mkdirSync(patch_dir, { recursive: true });
      }
      
      const originalContent = fs.readFileSync(filepath, 'utf8');
      const findings = scanContent(originalContent, filename);
      const { fixedContent, appliedFixes } = applyAutoFixes(originalContent, findings);
      
      if (appliedFixes.length === 0) {
        return {
          content: [{ type: "text", text: `ℹ️ No automatic fixes available for ${filename}` }]
        };
      }
      
      // Generate patch content
      const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
      let patchContent = `# SAST Security Patch\n`;
      patchContent += `# File: ${filepath}\n`;
      patchContent += `# Generated: ${new Date().toISOString()}\n`;
      patchContent += `# Fixes Applied: ${appliedFixes.length}\n\n`;
      
      const originalLines = originalContent.split('\n');
      const fixedLines = fixedContent.split('\n');
      
      patchContent += `--- ${filename}\toriginal\n`;
      patchContent += `+++ ${filename}\tfixed\n`;
      
      appliedFixes.forEach(fix => {
        patchContent += `@@ -${fix.line},1 +${fix.line},1 @@\n`;
        patchContent += `-${fix.original}\n`;
        patchContent += `+${fix.fixed}\n\n`;
      });
      
      patchContent += `\n# Summary of Changes:\n`;
      appliedFixes.forEach((fix, index) => {
        patchContent += `# ${index + 1}. ${fix.description}\n`;
      });
      
      const patchPath = path.join(patch_dir, `${filename}-security-fixes-${timestamp}.patch`);
      fs.writeFileSync(patchPath, patchContent);
      
      let response = `📝 Security Patch File Generated!\n\n`;
      response += `📄 Source File: ${filename}\n`;
      response += `🔧 Fixes Available: ${appliedFixes.length}\n`;
      response += `📁 Patch File: ${path.basename(patchPath)}\n`;
      response += `📂 Saved to: ${patch_dir}\n\n`;
      response += `💡 To apply the patch:\n`;
      response += `   1. Review the patch file\n`;
      response += `   2. Use the auto_fix_file tool to apply changes\n`;
      response += `   3. Or manually apply the suggested fixes\n`;
      
      return {
        content: [{ type: "text", text: response }]
      };
    } catch (error) {
      return {
        content: [{ type: "text", text: `❌ Error generating patch: ${error.message}` }]
      };
    }
  }
);

// SAST Tool: Get vulnerability information
server.tool(
  "get_vulnerability_info",
  "Get detailed information about a specific vulnerability type",
  {
    vuln_type: z.enum([
      "sql_injection",
      "xss", 
      "hardcoded_secrets",
      "command_injection",
      "weak_crypto",
      "path_traversal",
      "insecure_random",
      "debug_code"
    ]).describe("Type of vulnerability to get information about")
  },
  async ({ vuln_type }) => {
    const vulnInfo = vulnerabilityPatterns[vuln_type];
    
    if (!vulnInfo) {
      return {
        content: [{ type: "text", text: `❌ Unknown vulnerability type: ${vuln_type}` }]
      };
    }
    
    let info = `🔍 Vulnerability Information: ${vuln_type.toUpperCase()}\n\n`;
    info += `🚨 Severity: ${vulnInfo.severity}\n`;
    info += `📝 Description: ${vulnInfo.description}\n`;
    info += `🔧 Remediation: ${vulnInfo.remediation}\n\n`;
    info += `🎯 Detection Patterns:\n`;
    vulnInfo.patterns.forEach((pattern, index) => {
      info += `   ${index + 1}. ${pattern.source}\n`;
    });
    
    const fixConfig = autoFixPatterns[vuln_type];
    if (fixConfig) {
      info += `\n🛠️ Available Auto-Fixes:\n`;
      fixConfig.fixes.forEach((fix, index) => {
        info += `   ${index + 1}. ${fix.description}\n`;
      });
    }
    
    return {
      content: [{ type: "text", text: info }]
    };
  }
);

// Start our server in Stdio transport mode
const transport = new StdioServerTransport();
await server.connect(transport);
