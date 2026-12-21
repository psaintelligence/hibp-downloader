from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import Enum

from .hash_type import HashType


def parse_timestamp(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    dt = parsedate_to_datetime(value) if "," in value else datetime.fromisoformat(value)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


class PrefixMetadataDataSource(str, Enum):
    unknown_source_status = "unknown_source_status"
    local_source_ttl_cache = "local_source_ttl_cache"
    local_source_etag_match = "local_source_etag_match"
    remote_source_remote_cache = "remote_source_remote_cache"
    remote_source_origin_source = "remote_source_origin_source"


@dataclass()
class PrefixMetadata:
    prefix: str
    start_timestamp: datetime | None = field(default=None)
    hash_type: HashType | None = field(default=None)
    etag: str | None = field(default=None)
    bytes: int | None = field(default=None)
    server_timestamp: str | datetime | None = field(default=None)
    last_modified: str | datetime | None = field(default=None)
    content_encoding: str | None = field(default=None)
    content_checksum: str | None = field(default=None)
    data_source: PrefixMetadataDataSource | None = field(default=None)

    def __post_init__(self):
        self.server_timestamp = parse_timestamp(self.server_timestamp)
        self.last_modified = parse_timestamp(self.last_modified)

    def as_dict(self):
        return {k: v for k, v in asdict(self).items() if v is not None}
