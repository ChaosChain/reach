//! Worldline Reach: a local, read-only scan of coding-agent settings.
//!
//! The library starts no process, opens no socket and writes no file. The
//! binary writes only the files named on its command line.
pub mod card;
pub mod check;
pub mod compare;
pub mod model;
pub mod parse;
pub mod read;
pub mod report;
pub mod rules;
pub mod sarif;
pub mod scan;
pub mod sends;
pub mod servers;
pub mod share;
pub mod sources;
pub mod terminal;
pub mod words;
