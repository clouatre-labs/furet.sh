// corpus: Slack token shape (caught since issue #106 follow-up). Segment
// one contains a letter, so the value fails Slack's checksum format and
// GitHub push protection permits it; furet's looser shape regex matches.
const token = "xoxb-1234567X9012-1234567890123-XxXxInvalidChecksumXx";
