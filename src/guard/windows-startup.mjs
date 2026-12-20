// Windows places that start a program by themselves: registry keys read at sign-in,
// COM registrations (a DLL Explorer or another program loads), file handlers,
// scheduled tasks and services. Used by the Bash guard (reg.exe, schtasks.exe and
// sc.exe run from Git Bash) and the PowerShell guard.

export const RUN_KEY = new RegExp([
  String.raw`\\(?:run|runonce|runonceex|runservices|runservicesonce)(?:\\|$)`,
  String.raw`\\winlogon(?:\\|$)`,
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
  return String(program || '').toLowerCase().replace(/\.exe$/, '');
}

// `reg`, `schtasks` or `sc` with arguments that add or change something that starts
// by itself. `reg import` and `reg restore` cannot be seen into, so they always count.
export function windowsStartupCommand(program, args) {
  const name = bare(program);
  const list = (args || []).map((arg) => String(arg));
  if (name === 'reg') {
    const verb = list[0] || '';
    if (!REG_WRITES.test(verb)) return false;
    if (/^(?:import|restore|load)$/i.test(verb)) return true;
    return list.some((arg) => RUN_KEY.test(arg.replace(/\//g, '\\')));
  }
  if (name === 'schtasks') return list.some((arg) => /^[-/](?:create|change)$/i.test(arg));
  if (name === 'sc') return /^(?:create|config)$/i.test(list[0] || '');
  return false;
}
