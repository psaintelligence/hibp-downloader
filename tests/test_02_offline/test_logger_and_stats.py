import logging
import time

import pytest

from hibp_downloader.lib.logger import LoggingFormatterWrapper, _should_colorize
from hibp_downloader.models import (
    PrefixMetadata,
    PrefixMetadataDataSource,
    QueueItemStats,
    QueueItemStatsCompute,
    QueueRunningStats,
)


def test_logging_formatter_wrapper_defaults_and_no_mutation() -> None:
    # Works when fmt is omitted and name is passed (previously crashed on Any.replace)
    fmt_plain = LoggingFormatterWrapper(name="test-logger", colorize_levelname=False)
    assert fmt_plain.colorize_levelname is False

    record = logging.LogRecord(
        name="test-logger",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="hello",
        args=(),
        exc_info=None,
    )
    plain_output = fmt_plain.format(record)
    assert "\x1b[" not in plain_output
    assert "INFO | test-logger | hello" in plain_output
    assert record.levelname == "INFO"

    # Colorized formatter must NOT mutate record.levelname globally
    fmt_color = LoggingFormatterWrapper(name="test-logger", colorize_levelname=True)
    color_output = fmt_color.format(record)
    assert "\x1b[1;36mINFO\x1b[0m" in color_output
    assert record.levelname == "INFO"


def test_should_colorize_respects_no_color_and_non_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeTTY:
        def isatty(self) -> bool:
            return True

    class FakePipe:
        def isatty(self) -> bool:
            return False

    monkeypatch.delenv("NO_COLOR", raising=False)
    assert _should_colorize(FakeTTY()) is True
    assert _should_colorize(FakePipe()) is False

    monkeypatch.setenv("NO_COLOR", "1")
    assert _should_colorize(FakeTTY()) is False


def test_queue_item_stats_start_time_factory_and_prefix_count_sum() -> None:
    s1 = QueueItemStats(
        prefix_first="00000",
        prefix_last="00001",
        prefix_count=2,
        request_count=0,
        bytes_received=0,
        bytes_processed=100,
        local_source_ttl_cache_count=2,
        local_source_etag_match_count=0,
        remote_source_remote_cache_count=0,
        remote_source_origin_source_count=0,
        unknown_source_status_count=0,
    )
    time.sleep(0.01)
    s2 = QueueItemStats(
        prefix_first="00002",
        prefix_last="00004",
        prefix_count=3,
        request_count=1,
        bytes_received=50,
        bytes_processed=150,
        local_source_ttl_cache_count=2,
        local_source_etag_match_count=0,
        remote_source_remote_cache_count=1,
        remote_source_origin_source_count=0,
        unknown_source_status_count=0,
    )
    assert s2.start_time > s1.start_time

    # prefix_count_sum must sum item.prefix_count (5), NOT item.request_count (1)
    running = QueueRunningStats()
    running.add_item_stats(s1)
    running.add_item_stats(s2)
    assert running.prefix_count_sum == 5
    assert running.request_count_sum == 1


def test_queue_item_stats_compute_counts_local_cache_and_304_bytes() -> None:
    items = [
        PrefixMetadata(prefix="00000", bytes=100, data_source=PrefixMetadataDataSource.local_source_ttl_cache),
        PrefixMetadata(prefix="00001", bytes=200, data_source=PrefixMetadataDataSource.local_source_etag_match),
        PrefixMetadata(prefix="00002", bytes=300, data_source=PrefixMetadataDataSource.remote_source_remote_cache),
    ]
    computed = QueueItemStatsCompute(items).stats
    assert computed.prefix_count == 3
    assert computed.request_count == 2  # 304 + 200 hit API, TTL did not
    assert computed.bytes_processed == 600
    assert computed.bytes_received == 300  # only remote 200 transferred data
