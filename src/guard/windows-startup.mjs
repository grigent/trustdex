// Windows places that start a program by themselves: registry keys read at sign-in,
// COM registrations (a DLL Explorer or another program loads), file handlers,
// scheduled tasks and services. Used by the Bash guard (reg.exe, regedit.exe,
// schtasks.exe and sc.exe run from Git Bash) and the PowerShell guard.

export const RUN_KEY = new RegExp([
  String.raw`\\(?:run|runonce|runonceex|runservices|runservicesonce)(?:\\|$)`,
  String.raw`\\winlogon(?:\\|$)`,
  // Load and Run values here start programs at sign-in.
  String.raw`\\windows nt\\currentversion\\windows(?:\\|$)`,
  String.raw`\\image file execution options\\`,
  String.raw`\\silentprocessexit\\`,
  String.raw`\\policies\\explorer\\run(?:\\|$)`,
  // COM: a class whose server is a DLL or program is loaded by other programs.
  String.raw`\\classes\\(?:wow6432node\\)?clsid(?:\\|$)`,
  String.raw`\\(?:inprocserver32|localserver32|treatas|scriptletURL)(?:\\|$)`,
  // A file or protocol handler runs its command when a file or link is opened.
  String.raw`\\shell\\[^\\]+\\command(?:\\|$)`,
  String.raw`\\shellex(?:\\|$)`,
  String.raw`\\appinit_dlls`,
  String.raw`\\active setup\\installed components(?:\\|$)`,
  String.raw`\\explorer\\(?:user )?shell folders(?:\\|$)`,
  // A sign-in script set for the user.
  String.raw`^(?:hkcu|hkey_current_user):?\\environment(?:\\|$)`,
  String.raw`\\command processor(?:\\|$)`
].join('|'), 'i');

const REG_WRITES = /^(?:add|import|copy|restore|load)$/i;

function bare(program) {
  return String(program || '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
}

// `reg`, `regedit`, `schtasks` or `sc` with arguments that add or change something
// that starts by itself. `reg import`, `reg restore` and `regedit /s` read a file whose
// content cannot be seen here, so they always count. `cmd /c ...` is followed.
export function windowsStartupCommand(program, args, depth = 0) {
  const name = bare(program);
  const list = (args || []).map((arg) => String(arg));
  if (name === 'cmd') {
    // Git Bash turns `//c` into `/c` before cmd sees it.
    const at = list.findIndex((arg) => /^\/{1,2}[ck]$/i.test(arg));
    if (at < 0 || depth >= 4) return false;
    const rest = list.slice(at + 1);
    const commands = rest.length === 1 && /\s/.test(rest[0]) ? splitCmdLine(rest[0]) : [rest];
    return commands.some((words) => words.length > 0 && windowsStartupCommand(words[0], words.slice(1), depth + 1));
  }
  if (name === 'regedit') return list.some((arg) => /^[-/]s$/i.test(arg));
  if (name === 'reg') {
    const verb = list[0] || '';
    if (!REG_WRITES.test(verb)) return false;
    if (/^(?:import|restore|load)$/i.test(verb)) return true;
    return list.some((arg) => RUN_KEY.test(arg.replace(/\//g, '\\')));
  }
  // A WMI event subscription runs a command when an event fires (needs admin rights).
  if (name === 'wmic') return list.some((arg) => /subscription/i.test(arg)) && list.some((arg) => /^create$/i.test(arg));
  if (name === 'schtasks') return list.some((arg) => /^[-/](?:create|change)$/i.test(arg));
  if (name === 'sc') return /^(?:create|config)$/i.test(list[0] || '');
  return false;
}

// A cmd.exe command line split into commands (at &, &&, ||, |) and words. Double
// quotes group words; backslashes are ordinary characters, as in cmd.
export function splitCmdLine(line) {
  const commands = [];
  let words = [];
  let word = '';
  let has = false;
  let quoted = false;
  const endWord = () => {
    if (has) words.push(word);
    word = '';
    has = false;
  };
  const text = String(line);
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === '"') { quoted = !quoted; has = true; continue; }
    if (!quoted && c === '^' && i + 1 < text.length) { word += text[i + 1]; has = true; i += 1; continue; }
    if (!quoted && /\s/.test(c)) { endWord(); continue; }
    if (!quoted && (c === '&' || c === '|')) {
      endWord();
      if (words.length) commands.push(words);
      words = [];
      if (text[i + 1] === c) i += 1;
      continue;
    }
    word += c;
    has = true;
  }
  endWord();
  if (words.length) commands.push(words);
  return commands;
}

// PowerShell text that creates a WMI event subscription: a consumer that runs a
// command or script, bound to a filter.
export const WMI_SUBSCRIPTION = /\b(?:CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)\b/i;
export const WMI_WRITERS = /\b(?:Set-WmiInstance|New-CimInstance|swmi)\b|\[wmiclass\]|\.CreateInstance\s*\(/i;
