# Basic MCP Server with SAST

A comprehensive Model Context Protocol (MCP) server implementation with Static Application Security Testing (SAST) capabilities using Node.js.

## Features

### 🔍 SAST Security Testing
- **File Scanning**: Analyze individual files for security vulnerabilities
- **Directory Scanning**: Recursively scan entire project directories
- **Git Repository Scanning**: Clone and analyze remote repositories
- **Multi-Language Support**: JavaScript, TypeScript, Python, Java, C#, PHP, Ruby, Go, C/C++, SQL, HTML

### 🚨 Vulnerability Detection
- **Critical**: SQL injection, command injection, hard-coded secrets
- **High**: XSS vulnerabilities, path traversal
- **Medium**: Weak cryptography, insecure random generation
- **Low**: Debug code, TODO comments

## Setup

1. Install dependencies:
   ```bash
   npm install
   ```

2. Run the server:
   ```bash
   npm start
   ```

## Usage with Claude Desktop

To connect this MCP server to Claude Desktop, ensure it's added to your configuration file:
```json
{
  "mcpServers": {
    "mcp-basic-server": {
      "command": "node",
      "args": [
        "C:/Users/sathy/mcp-server-basic/server.js"
      ]
    }
  }
}
```

## Available Tools

### Basic Tools
- **echo**: Echoes any message passed to it
  - Parameters: `message` (string) - The message to echo

### SAST Tools
- **scan_file**: Perform SAST on a single file
  - Parameters: `filepath` (string) - Absolute path to the file
  
- **scan_directory**: Perform SAST on all files in a directory recursively
  - Parameters: `dirpath` (string) - Absolute path to the directory
  
- **scan_git_repo**: Clone and scan a Git repository
  - Parameters: 
    - `repo_url` (string) - Git repository URL
    - `branch` (string, optional) - Branch to scan
    
- **get_vulnerability_info**: Get details about vulnerability types
  - Parameters: `vuln_type` (enum) - Type of vulnerability

## Example Usage

Once connected to Claude Desktop, you can use commands like:

```
"Scan this file for security issues: C:\path\to\myfile.js"
"Perform SAST on the directory: C:\Users\sathy\my-project"
"Scan this Git repository: https://github.com/user/repo"
"Tell me about SQL injection vulnerabilities"
```

## Supported File Types

- **JavaScript/TypeScript**: .js, .ts, .jsx, .tsx, .vue
- **Python**: .py
- **Java**: .java
- **C#**: .cs
- **PHP**: .php
- **Ruby**: .rb
- **Go**: .go
- **C/C++**: .cpp, .c, .h
- **SQL**: .sql
- **Markup**: .xml, .html, .htm

## Security Patterns Detected

### Critical Issues
- SQL injection through string concatenation
- Command injection in exec/system calls
- Hard-coded passwords, API keys, secrets

### High Issues
- XSS through innerHTML manipulation
- Path traversal vulnerabilities

### Medium Issues
- Weak cryptographic algorithms (MD5, SHA1, DES)
- Insecure random number generation

### Low Issues
- Debug statements (console.log, print)
- TODO/FIXME comments

## Extending the Scanner

To add new vulnerability patterns, modify the `vulnerabilityPatterns` object in server.js:

```javascript
new_vulnerability: {
  patterns: [
    /your-regex-pattern/gi
  ],
  severity: "High",
  description: "Description of the vulnerability",
  remediation: "How to fix this issue"
}
```
