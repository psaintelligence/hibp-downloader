def is_match_error_warn(content: str, match_excludes: list[str]) -> bool:
    return is_match_strings(content, match_strings=["error", "ERROR", "warn", "WARN"], match_excludes=match_excludes)


def is_match_strings(content: str, match_strings: list[str], match_excludes: list[str]) -> bool:
    for content_line in content.split("\n"):
        if any(match_string in content_line for match_string in match_strings) and is_match_wo_excludes(
            content_line=content_line, match_excludes=match_excludes
        ):
            return True

    return False


def is_match_wo_excludes(content_line: str, match_excludes: list[str]) -> bool:
    return all(match_exclude not in content_line for match_exclude in match_excludes)
