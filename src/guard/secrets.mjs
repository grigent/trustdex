// Secret and keychain rules: names and patterns used by the Bash guard.

// SSH tools use private keys without revealing them; passing a key path to them is normal.
const KEY_USERS = new Set(['ssh', 'scp', 'sftp', 'ssh-add', 'ssh-keygen', 'autossh', 'mosh']);

const NETWORK_SENDERS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'http', 'https', 'xh', 'telnet', 'ftp', 'sftp', 'scp', 'rsync']);
const ENV_DUMPERS = new Set(['env', 'printenv', 'set', 'declare', 'compgen']);
const DOTENV_RE = /(?:^|[/@'"=])\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[\w-]+)?['"]?$/;

const KEYCHAIN_READ =/^(?:find-generic-password|find-internet-password|find-certificate|dump-keychain|export)$/;

// Windows saved credentials: `vaultcmd /listcreds` prints the vault's entries, the
// WinRT PasswordVault and the CredentialManager module's Get-StoredCredential return
// saved passwords. `cmdkey /list` only names the entries and is not flagged.
function windowsVaultRead(program, args) {
  return String(program).toLowerCase().replace(/\.exe$/, '') === 'vaultcmd' && args.some((arg) => /^[-/]listcreds\b/i.test(String(arg)));
}
const WINDOWS_VAULT_TEXT = /\bWindows\.Security\.Credentials\.PasswordVault\b|\bGet-StoredCredential\b/i;

export { KEY_USERS, NETWORK_SENDERS, ENV_DUMPERS, DOTENV_RE, KEYCHAIN_READ, windowsVaultRead, WINDOWS_VAULT_TEXT };
