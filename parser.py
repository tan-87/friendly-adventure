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
