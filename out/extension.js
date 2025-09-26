"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.activate = activate;
exports.deactivate = deactivate;
const vscode = __importStar(require("vscode"));
const child_process_1 = require("child_process");
const path = __importStar(require("path"));
let diagnostics;
let typingTimer;
let rulesDirGlobal;
let output;
function activate(context) {
    diagnostics = vscode.languages.createDiagnosticCollection('cognitivtrust');
    context.subscriptions.push(diagnostics);
    output = vscode.window.createOutputChannel('CognitivTrust');
    context.subscriptions.push(output);
    output.appendLine('CognitivTrust activated.');
    vscode.window.setStatusBarMessage('CognitivTrust: activated', 2500);
    const enrichCommand = vscode.commands.registerCommand('cognitivtrust.enrichPrompt', enrichPromptCommand);
    const scanCommand = vscode.commands.registerCommand('cognitivtrust.scanCurrentFile', scanActiveEditor);
    context.subscriptions.push(enrichCommand, scanCommand);
    const config = vscode.workspace.getConfiguration();
    const enableTypingScan = config.get('cognitivtrust.enableTypingScan', true);
    const enableSaveScan = config.get('cognitivtrust.enableSaveScan', true);
    const debounceMs = config.get('cognitivtrust.typingDebounceMs', 800);
    rulesDirGlobal = context.asAbsolutePath(path.join('resources', 'semgrep-rules'));
    if (enableTypingScan) {
        context.subscriptions.push(vscode.workspace.onDidChangeTextDocument((e) => {
            if (!e.document || e.document.languageId === 'Log')
                return;
            if (typingTimer) {
                clearTimeout(typingTimer);
            }
            typingTimer = setTimeout(() => {
                if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document === e.document) {
                    output.appendLine(`Typing scan: ${e.document.fileName}`);
                    runSemgrepOnDocument(e.document);
                }
            }, debounceMs);
        }));
    }
    if (enableSaveScan) {
        context.subscriptions.push(vscode.workspace.onDidSaveTextDocument((doc) => {
            output.appendLine(`Save scan: ${doc.fileName}`);
            runSemgrepOnDocument(doc);
        }));
    }
    context.subscriptions.push(vscode.languages.registerCodeActionsProvider({ scheme: 'file', language: '*' }, new SecretAutofixProvider(), {
        providedCodeActionKinds: SecretAutofixProvider.providedCodeActionKinds,
    }));
}
function deactivate() {
    diagnostics.clear();
    diagnostics.dispose();
}
async function enrichPromptCommand() {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
        vscode.window.showInformationMessage('Open a file to enrich prompts.');
        return;
    }
    const selection = editor.selection;
    const selectedText = editor.document.getText(selection) || editor.document.getText();
    const enriched = enrichPrompt(selectedText);
    await vscode.env.clipboard.writeText(enriched);
    vscode.window.showInformationMessage('CognitivTrust: Enriched prompt copied to clipboard.');
    output.appendLine('Prompt enriched and copied to clipboard.');
}
function enrichPrompt(original) {
    const checklist = [
        'Avoid hardcoded secrets; use env vars or secret manager.',
        'Enforce authentication and authorization checks on sensitive operations.',
        'Validate and sanitize all inputs; use parameterized queries.',
        'Use latest stable library versions; avoid deprecated APIs.',
        'Implement proper error handling; do not leak sensitive info in logs.',
        'Follow least privilege; restrict external permissions and tokens.',
    ];
    const header = 'Security Requirements:';
    return `${original}\n\n${header}\n- ${checklist.join('\n- ')}`;
}
async function scanActiveEditor() {
    if (!vscode.window.activeTextEditor)
        return;
    await runSemgrepOnDocument(vscode.window.activeTextEditor.document);
}
async function runSemgrepOnDocument(document) {
    const semgrepPath = vscode.workspace.getConfiguration().get('cognitivtrust.semgrepPath', 'semgrep');
    const workspaceFolder = vscode.workspace.getWorkspaceFolder(document.uri);
    const cwd = workspaceFolder?.uri.fsPath || path.dirname(document.uri.fsPath);
    const rulesDir = rulesDirGlobal ?? path.join(__dirname, 'semgrep-rules');
    // Prefer public rules + local; if public rules cause CA issues, fall back to local only
    const baseArgs = ['--json', '--disable-version-check'];
    const argsWithPublic = [...baseArgs, '--config', rulesDir, '--config', 'p/secrets', document.fileName];
    const argsLocalOnly = [...baseArgs, '--config', rulesDir, document.fileName];
    try {
        output.appendLine(`[run] ${semgrepPath} ${argsWithPublic.join(' ')} (cwd=${cwd})`);
        let stdout = await execProcess(semgrepPath, argsWithPublic, { cwd });
        const results = parseSemgrepJson(stdout);
        applyDiagnostics(document, results);
        output.appendLine(`[results] ${results.length} finding(s) for ${document.fileName}`);
    }
    catch (err) {
        const message = String(err?.message || err);
        output.appendLine(`[error] ${message}`);
        if (message.toLowerCase().includes('ca-certs') || message.includes('Exit 2')) {
            try {
                output.appendLine('[fallback] Retrying without public ruleset…');
                const stdout = await execProcess(semgrepPath, argsLocalOnly, { cwd });
                const results = parseSemgrepJson(stdout);
                applyDiagnostics(document, results);
                output.appendLine(`[results] ${results.length} finding(s) (local rules) for ${document.fileName}`);
                vscode.window.setStatusBarMessage('CognitivTrust: used local rules (no network).', 3000);
                return;
            }
            catch (e) {
                output.appendLine(`[fallback-error] ${String(e?.message || e)}`);
            }
        }
        vscode.window.setStatusBarMessage('CognitivTrust: Semgrep scan failed. See Output: CognitivTrust.', 4000);
    }
}
function execProcess(cmd, args, options) {
    return new Promise((resolve, reject) => {
        const child = (0, child_process_1.spawn)(cmd, args, {
            cwd: options.cwd,
            shell: process.platform === 'win32',
            env: {
                ...process.env,
                SEMGREP_DISABLE_VERSION_CHECK: '1',
            },
        });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (d) => (stdout += d.toString()));
        child.stderr.on('data', (d) => (stderr += d.toString()));
        child.on('error', reject);
        child.on('close', (code) => {
            if (code === 0 || (code === 1 && stdout)) {
                // semgrep returns 1 when findings are present
                resolve(stdout);
            }
            else {
                reject(new Error(`Exit ${code}: ${stderr || stdout}`));
            }
        });
    });
}
function parseSemgrepJson(jsonText) {
    try {
        const parsed = JSON.parse(jsonText);
        const results = (parsed?.results || []).map((r) => ({
            check_id: r.check_id,
            path: r.path,
            start: { line: r.start?.line ?? 1, col: r.start?.col ?? 1 },
            end: { line: r.end?.line ?? r.start?.line ?? 1, col: r.end?.col ?? r.start?.col ?? 1 },
            extra: r.extra,
        }));
        return results;
    }
    catch (e) {
        console.error('Failed to parse semgrep JSON', e);
        return [];
    }
}
function applyDiagnostics(document, findings) {
    const uri = document.uri;
    const diags = [];
    for (const f of findings) {
        if (path.normalize(f.path) !== path.normalize(document.fileName))
            continue;
        const startPos = new vscode.Position(Math.max(f.start.line - 1, 0), Math.max(f.start.col - 1, 0));
        const endPos = new vscode.Position(Math.max(f.end.line - 1, 0), Math.max(f.end.col - 1, 0));
        const range = new vscode.Range(startPos, endPos);
        const message = `[${f.check_id}] ${f.extra?.message ?? 'Security issue detected'}`;
        const severity = mapSeverity(f.extra?.severity);
        const diag = new vscode.Diagnostic(range, message, severity);
        diag.code = f.check_id;
        diags.push(diag);
    }
    diagnostics.set(uri, diags);
}
function mapSeverity(sev) {
    switch ((sev || '').toLowerCase()) {
        case 'error':
        case 'high':
            return vscode.DiagnosticSeverity.Error;
        case 'warning':
        case 'medium':
            return vscode.DiagnosticSeverity.Warning;
        default:
            return vscode.DiagnosticSeverity.Information;
    }
}
class SecretAutofixProvider {
    provideCodeActions(document, range, context) {
        const fixes = [];
        for (const diag of context.diagnostics) {
            if (typeof diag.code === 'string' && diag.code.includes('hardcoded-secret')) {
                const fix = new vscode.CodeAction('Replace with process.env.SECRET', vscode.CodeActionKind.QuickFix);
                fix.diagnostics = [diag];
                fix.edit = new vscode.WorkspaceEdit();
                const line = document.lineAt(range.start.line);
                // naive replacement of quoted secret value on the line
                const secretRegex = /(['"])\w[\w\-:\/+=]{8,}\1/;
                const match = line.text.match(secretRegex);
                if (match) {
                    const start = new vscode.Position(line.lineNumber, match.index ?? 0);
                    const end = new vscode.Position(line.lineNumber, (match.index ?? 0) + match[0].length);
                    fix.edit.replace(document.uri, new vscode.Range(start, end), 'process.env.SECRET');
                    fix.isPreferred = true;
                    fixes.push(fix);
                }
            }
        }
        return fixes;
    }
}
SecretAutofixProvider.providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];
//# sourceMappingURL=extension.js.map