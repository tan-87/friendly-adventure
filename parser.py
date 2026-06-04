import re
import csv


def clean_volatility_output(output: str) -> str:
    filtered_lines = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith('Progress:'):
            continue
        if stripped.startswith('Volatility 3 Framework'):
            continue
        filtered_lines.append(line.rstrip())
    return '\n'.join(filtered_lines).strip()


def parse_table_output(output: str):
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None

    candidate_index = None
    headers = None
    for idx, line in enumerate(lines):
        parts = [part.strip() for part in re.split(r'\t+|\s{2,}', line.strip()) if part.strip()]
        if len(parts) >= 2:
            headers = parts
            candidate_index = idx
            break

    if headers is None:
        return None

    rows = []
    for line in lines[candidate_index + 1:]:
        parts = [part.strip() for part in re.split(r'\t+|\s{2,}', line.strip()) if part.strip()]
        if len(parts) < len(headers):
            continue
        if len(parts) > len(headers):
            row = parts[:len(headers) - 1] + ['  '.join(parts[len(headers) - 1:])]
        else:
            row = parts
        rows.append(row)

    if not rows:
        return None

    return {'headers': headers, 'rows': rows}


def parse_csv_table_output(output: str):
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None

    reader = csv.reader(lines)
    rows = [row for row in reader if row]
    if len(rows) < 2:
        return None

    headers = [cell.strip() for cell in rows[0]]
    data_rows = []
    for row in rows[1:]:
        cleaned_row = [cell.strip() for cell in row]
        if len(cleaned_row) < len(headers):
            cleaned_row.extend([''] * (len(headers) - len(cleaned_row)))
        elif len(cleaned_row) > len(headers):
            cleaned_row = cleaned_row[:len(headers) - 1] + [', '.join(cleaned_row[len(headers) - 1:]).strip()]
        data_rows.append(cleaned_row)

    if not data_rows:
        return None

    return {'headers': headers, 'rows': data_rows}


_MALFIND_ROW_RE = re.compile(
    r'^\s*(\d+)\s+(.+?)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d+)(?:\s+(.*))?$'
)
_MALFIND_DISASM_RE = re.compile(r'^\s*0x[0-9a-fA-F]+:\s+')
_MALFIND_HEX_RE = re.compile(r'^\s*(?:[0-9a-fA-F]{2}\s+){4,}[0-9a-fA-F]{2}(?:\s+.*)?$')


def _hex_to_int(value: str):
    try:
        return int(value, 16)
    except Exception:
        return None


def _format_hex_size(start_vpn: str, end_vpn: str) -> str:
    start_int = _hex_to_int(start_vpn)
    end_int = _hex_to_int(end_vpn)
    if start_int is None or end_int is None or end_int < start_int:
        return ''
    return hex((end_int - start_int) + 1)


def _malfind_suspicion_score(protection: str, hex_lines, disasm_lines, note_lines) -> int:
    score = 10
    upper_protection = (protection or '').upper()

    if 'EXECUTE_READWRITE' in upper_protection:
        score += 50
    elif 'EXECUTE_WRITECOPY' in upper_protection:
        score += 40
    elif 'EXECUTE_READ' in upper_protection:
        score += 30
    elif 'EXECUTE' in upper_protection:
        score += 20

    if hex_lines:
        score += 12
    if disasm_lines:
        score += 12
    if any('disabled' in line.lower() for line in note_lines):
        score += 5

    return min(score, 100)


def parse_malfind_output(output: str):
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None

    rows = []
    cursor = 0

    while cursor < len(lines):
        match = _MALFIND_ROW_RE.match(lines[cursor])
        if not match:
            cursor += 1
            continue

        pid, process_name, start_vpn, end_vpn, tag, protection, commit_charge, private_memory, tail = match.groups()
        details = []
        if tail:
            details.append(tail.strip())

        next_cursor = cursor + 1
        while next_cursor < len(lines) and not _MALFIND_ROW_RE.match(lines[next_cursor]):
            details.append(lines[next_cursor].strip())
            next_cursor += 1

        hex_lines = [line for line in details if _MALFIND_HEX_RE.match(line)]
        disasm_lines = [line for line in details if _MALFIND_DISASM_RE.match(line)]
        note_lines = [line for line in details if line not in hex_lines and line not in disasm_lines]

        size = _format_hex_size(start_vpn, end_vpn)
        hex_preview = hex_lines[:4]
        disasm_preview = disasm_lines[:6]
        yara_matches = [line for line in details if 'yara' in line.lower()]
        raw_block = [lines[cursor]] + details
        protection_upper = protection.upper()
        injection_indicators = []
        if 'EXECUTE' in protection_upper:
            injection_indicators.append(protection)
        if hex_lines:
            injection_indicators.append('Hexdump present')
        if disasm_lines:
            injection_indicators.append('Disassembly present')
        if any('disabled' in line.lower() for line in note_lines):
            injection_indicators.append('Page state reported as disabled')
        if yara_matches:
            injection_indicators.append('YARA match detected')

        rows.append({
            'process_name': process_name.strip(),
            'pid': pid,
            'base_address': start_vpn,
            'end_address': end_vpn,
            'size': size,
            'tag': tag,
            'protection': protection,
            'commit_charge': commit_charge,
            'private_memory': private_memory,
            'hex_preview': hex_preview,
            'disasm_preview': disasm_preview,
            'process_path': None,
            'creation_time': None,
            'vad': {
                'start_vpn': start_vpn,
                'end_vpn': end_vpn,
                'tag': tag,
                'protection': protection,
                'commit_charge': commit_charge,
                'private_memory': private_memory,
                'size': size,
            },
            'notes': note_lines,
            'yara_matches': yara_matches,
            'injection_indicators': injection_indicators,
            'suspicion_score': _malfind_suspicion_score(protection, hex_lines, disasm_lines, note_lines),
            'raw_block': '\n'.join(raw_block),
        })

        cursor = next_cursor

    if not rows:
        return None

    return {
        'headers': ['Process Name', 'PID', 'Base Address', 'Size', 'Protection', 'Hex Preview', 'Suspicion Score'],
        'rows': rows,
        'row_count': len(rows),
    }
