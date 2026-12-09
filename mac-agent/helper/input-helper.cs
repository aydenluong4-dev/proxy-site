// Windows counterpart of input-helper.swift.
// Reads one JSON command per line on stdin and injects mouse/keyboard/scroll events with SendInput.
// Compiled by scripts/build-helper.js with the C# compiler that ships with Windows (.NET Framework 4.x),
// so it deliberately sticks to C# 5 syntax and has no dependencies.
//
// Protocol (same as the macOS helper):
//   {"k":"mm","x":..,"y":..}                 move (x/y in physical screen pixels)
//   {"k":"md"|"mu","x":..,"y":..,"b":0|1|2}  button down/up (0 left, 1 middle, 2 right)
//   {"k":"wh","dx":..,"dy":..}               scroll (browser deltas: dy > 0 = scroll down)
//   {"k":"kd"|"ku","c":vk,"f":flags}         key down/up; c = Windows virtual-key | 0x100 for extended keys
//   {"k":"text","s":"..."}                   type Unicode text
//   {"k":"reset"}                            release every held key and button
// Modifier flags (f) are ignored on Windows: modifier keys arrive as their own kd/ku events.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

static class InputHelper
{
    // ------------------------------------------------------------------ Win32
    [StructLayout(LayoutKind.Sequential)]
    struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)]
    struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Explicit)]
    struct INPUTUNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)]
    struct INPUT { public uint type; public INPUTUNION u; }

    const uint INPUT_MOUSE = 0, INPUT_KEYBOARD = 1;
    const uint MOUSEEVENTF_MOVE = 0x0001, MOUSEEVENTF_LEFTDOWN = 0x0002, MOUSEEVENTF_LEFTUP = 0x0004,
               MOUSEEVENTF_RIGHTDOWN = 0x0008, MOUSEEVENTF_RIGHTUP = 0x0010, MOUSEEVENTF_MIDDLEDOWN = 0x0020,
               MOUSEEVENTF_MIDDLEUP = 0x0040, MOUSEEVENTF_WHEEL = 0x0800, MOUSEEVENTF_HWHEEL = 0x1000,
               MOUSEEVENTF_VIRTUALDESK = 0x4000, MOUSEEVENTF_ABSOLUTE = 0x8000;
    const uint KEYEVENTF_EXTENDEDKEY = 0x0001, KEYEVENTF_KEYUP = 0x0002, KEYEVENTF_UNICODE = 0x0004;
    const int SM_XVIRTUALSCREEN = 76, SM_YVIRTUALSCREEN = 77, SM_CXVIRTUALSCREEN = 78, SM_CYVIRTUALSCREEN = 79;

    [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);
    [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll")] static extern uint MapVirtualKey(uint code, uint mapType);
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr value);

    static readonly int InputSize = Marshal.SizeOf(typeof(INPUT));
    static int posX, posY;
    static readonly HashSet<int> heldButtons = new HashSet<int>();
    static readonly HashSet<int> heldKeys = new HashSet<int>();

    static void Send(INPUT[] inputs)
    {
        if (inputs.Length > 0) SendInput((uint)inputs.Length, inputs, InputSize);
    }

    static INPUT Mouse(uint flags, int dx, int dy, uint data)
    {
        INPUT i = new INPUT();
        i.type = INPUT_MOUSE;
        i.u.mi.dx = dx; i.u.mi.dy = dy; i.u.mi.mouseData = data; i.u.mi.dwFlags = flags;
        return i;
    }

    static INPUT Key(int code, bool down)
    {
        int vk = code & 0xFF;
        uint flags = down ? 0u : KEYEVENTF_KEYUP;
        if ((code & 0x100) != 0) flags |= KEYEVENTF_EXTENDEDKEY;
        INPUT i = new INPUT();
        i.type = INPUT_KEYBOARD;
        i.u.ki.wVk = (ushort)vk;
        i.u.ki.wScan = (ushort)MapVirtualKey((uint)vk, 0); // MAPVK_VK_TO_VSC; some apps/games read the scan code
        i.u.ki.dwFlags = flags;
        return i;
    }

    static INPUT Unicode(char ch, bool down)
    {
        INPUT i = new INPUT();
        i.type = INPUT_KEYBOARD;
        i.u.ki.wVk = 0;
        i.u.ki.wScan = ch;
        i.u.ki.dwFlags = KEYEVENTF_UNICODE | (down ? 0u : KEYEVENTF_KEYUP);
        return i;
    }

    // Absolute moves are normalized to 0..65535 over the whole virtual desktop (all monitors).
    static INPUT MoveTo(int x, int y, uint extraFlags)
    {
        int vx = GetSystemMetrics(SM_XVIRTUALSCREEN), vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        int vw = Math.Max(2, GetSystemMetrics(SM_CXVIRTUALSCREEN)), vh = Math.Max(2, GetSystemMetrics(SM_CYVIRTUALSCREEN));
        int nx = (int)Math.Round((x - vx) * 65535.0 / (vw - 1));
        int ny = (int)Math.Round((y - vy) * 65535.0 / (vh - 1));
        return Mouse(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | extraFlags, nx, ny, 0);
    }

    static uint ButtonFlag(int b, bool down)
    {
        if (b == 2) return down ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
        if (b == 1) return down ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
        return down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
    }

    static void ReleaseAll()
    {
        List<INPUT> list = new List<INPUT>();
        foreach (int b in heldButtons) list.Add(MoveTo(posX, posY, ButtonFlag(b, false)));
        foreach (int k in heldKeys) list.Add(Key(k, false));
        heldButtons.Clear();
        heldKeys.Clear();
        Send(list.ToArray());
    }

    // ------------------------------------------------------------------ commands
    static double Num(Dictionary<string, object> c, string key)
    {
        object v;
        if (c.TryGetValue(key, out v) && v is double) return (double)v;
        return 0;
    }

    static void Handle(Dictionary<string, object> c)
    {
        object kv;
        if (!c.TryGetValue("k", out kv) || !(kv is string)) return;
        string k = (string)kv;
        switch (k)
        {
            case "mm":
                posX = (int)Num(c, "x"); posY = (int)Num(c, "y");
                Send(new INPUT[] { MoveTo(posX, posY, 0) });
                break;
            case "md":
            case "mu":
            {
                posX = (int)Num(c, "x"); posY = (int)Num(c, "y");
                int b = (int)Num(c, "b");
                if (b < 0 || b > 2) return;
                bool down = k == "md";
                if (down) heldButtons.Add(b); else heldButtons.Remove(b);
                // Windows detects double/triple clicks from timing and position itself, so the click count is not needed.
                Send(new INPUT[] { MoveTo(posX, posY, ButtonFlag(b, down)) });
                break;
            }
            case "wh":
            {
                // Browser dy > 0 = scroll down; Windows wheel > 0 = scroll up (120 per notch), hence the negation.
                // Browser dx > 0 = scroll right, which matches Windows HWHEEL > 0.
                int dy = (int)Num(c, "dy"), dx = (int)Num(c, "dx");
                List<INPUT> list = new List<INPUT>();
                if (dy != 0) list.Add(Mouse(MOUSEEVENTF_WHEEL, 0, 0, unchecked((uint)(-dy))));
                if (dx != 0) list.Add(Mouse(MOUSEEVENTF_HWHEEL, 0, 0, unchecked((uint)dx)));
                Send(list.ToArray());
                break;
            }
            case "kd":
            case "ku":
            {
                int code = (int)Num(c, "c");
                if (code <= 0 || code > 0x1FF) return;
                bool down = k == "kd";
                Send(new INPUT[] { Key(code, down) });
                if (down) heldKeys.Add(code); else heldKeys.Remove(code);
                break;
            }
            case "text":
            {
                object sv;
                if (!c.TryGetValue("s", out sv) || !(sv is string)) return;
                string s = (string)sv;
                List<INPUT> list = new List<INPUT>();
                foreach (char ch in s)
                {
                    if (ch == '\r') continue;
                    if (ch == '\n') { list.Add(Key(0x0D, true)); list.Add(Key(0x0D, false)); continue; }
                    list.Add(Unicode(ch, true));
                    list.Add(Unicode(ch, false));
                }
                Send(list.ToArray());
                break;
            }
            case "reset":
                ReleaseAll();
                break;
        }
    }

    // ------------------------------------------------------------------ minimal JSON (flat objects of strings/numbers/bools)
    static Dictionary<string, object> ParseObject(string s)
    {
        int i = 0;
        Dictionary<string, object> d = new Dictionary<string, object>();
        Ws(s, ref i);
        if (i >= s.Length || s[i] != '{') return null;
        i++;
        Ws(s, ref i);
        if (i < s.Length && s[i] == '}') return d;
        while (i < s.Length)
        {
            Ws(s, ref i);
            string key = ParseString(s, ref i);
            if (key == null) return null;
            Ws(s, ref i);
            if (i >= s.Length || s[i] != ':') return null;
            i++;
            Ws(s, ref i);
            object val;
            if (i >= s.Length) return null;
            char ch = s[i];
            if (ch == '"') { val = ParseString(s, ref i); if (val == null) return null; }
            else if (ch == 't' && string.CompareOrdinal(s, i, "true", 0, 4) == 0) { val = true; i += 4; }
            else if (ch == 'f' && string.CompareOrdinal(s, i, "false", 0, 5) == 0) { val = false; i += 5; }
            else if (ch == 'n' && string.CompareOrdinal(s, i, "null", 0, 4) == 0) { val = null; i += 4; }
            else
            {
                int start = i;
                while (i < s.Length && "+-0123456789.eE".IndexOf(s[i]) >= 0) i++;
                double num;
                if (!double.TryParse(s.Substring(start, i - start), NumberStyles.Float, CultureInfo.InvariantCulture, out num)) return null;
                val = num;
            }
            d[key] = val;
            Ws(s, ref i);
            if (i < s.Length && s[i] == ',') { i++; continue; }
            if (i < s.Length && s[i] == '}') return d;
            return null;
        }
        return null;
    }

    static void Ws(string s, ref int i) { while (i < s.Length && char.IsWhiteSpace(s[i])) i++; }

    static string ParseString(string s, ref int i)
    {
        if (i >= s.Length || s[i] != '"') return null;
        i++;
        StringBuilder sb = new StringBuilder();
        while (i < s.Length)
        {
            char ch = s[i++];
            if (ch == '"') return sb.ToString();
            if (ch != '\\') { sb.Append(ch); continue; }
            if (i >= s.Length) return null;
            char e = s[i++];
            switch (e)
            {
                case '"': sb.Append('"'); break;
                case '\\': sb.Append('\\'); break;
                case '/': sb.Append('/'); break;
                case 'b': sb.Append('\b'); break;
                case 'f': sb.Append('\f'); break;
                case 'n': sb.Append('\n'); break;
                case 'r': sb.Append('\r'); break;
                case 't': sb.Append('\t'); break;
                case 'u':
                {
                    int code;
                    if (i + 4 > s.Length || !int.TryParse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code)) return null;
                    sb.Append((char)code);
                    i += 4;
                    break;
                }
                default: return null;
            }
        }
        return null;
    }

    // ------------------------------------------------------------------ main
    static void MakeDpiAware()
    {
        // Coordinates from the agent are physical pixels, so the helper must not be DPI-virtualized.
        try { if (SetProcessDpiAwarenessContext(new IntPtr(-4))) return; } // PER_MONITOR_AWARE_V2 (Windows 10 1703+)
        catch (EntryPointNotFoundException) { }
        try { SetProcessDPIAware(); } catch (EntryPointNotFoundException) { }
    }

    static int Main()
    {
        if (Environment.OSVersion.Platform != PlatformID.Win32NT)
        {
            Console.Error.WriteLine("input-helper.exe only runs on Windows");
            return 1;
        }
        MakeDpiAware();
        // Read stdin as UTF-8 through a stream: setting Console.InputEncoding fails when there is no console window.
        System.IO.StreamReader input = new System.IO.StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
        string line;
        while ((line = input.ReadLine()) != null)
        {
            if (line.Length == 0 || line.Length > 8192) continue;
            Dictionary<string, object> obj = ParseObject(line);
            if (obj == null) continue;
            try { Handle(obj); }
            catch (Exception ex) { Console.Error.WriteLine("[input-helper] " + ex.Message); }
        }
        ReleaseAll();
        return 0;
    }
}
