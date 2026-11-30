// Secret and keychain rules: names and patterns used by the Bash guard.

// SSH tools use private keys without revealing them; passing a key path to them is normal.
const KEY_USERS = new Set(['ssh', 'scp', 'sftp', 'ssh-add', 'ssh-keygen', 'autossh', 'mosh']);

const NETWORK_SENDERS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'http', 'https', 'xh', 'telnet', 'ftp', 'sftp', 'scp', 'rsync']);
const ENV_DUMPERS = new Set(['env', 'printenv', 'set', 'declare', 'compgen']);
const DOTENV_RE = /(?:^|[/@'"=])\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[\w-]+)?['"]?$/;

const KEYCHAIN_READ =/^(?:find-generic-password|find-internet-password|find-certificate|dump-keychain|export)$/;

export { KEY_USERS, NETWORK_SENDERS, ENV_DUMPERS, DOTENV_RE, KEYCHAIN_READ };
