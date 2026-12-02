use std::io::{self, Write};

use serde_json::Value;

use crate::{BondCommand, Command, field, write_status_failure};

pub fn print_failure(
    out: &mut impl Write,
    command: &Command,
    status: u16,
    body: &[u8],
) -> io::Result<()> {
    match command {
        Command::Bond(BondCommand::SetMtu { .. }) => {
            // RustTier encodes API errors as JSON strings. The original service sends text.
            write!(out, "{status} Failed to set MTU: ")?;
            if let Ok(message) = serde_json::from_slice::<String>(body) {
                out.write_all(message.as_bytes())?;
            } else {
                out.write_all(body)?;
            }
        }
        Command::Bond(BondCommand::List | BondCommand::Show { .. }) | Command::ListBonds
            if status == 0 =>
        {
            write!(out, "Error connecting to the ZeroTier service: ")?;
            out.write_all(body)?;
            return writeln!(
                out,
                "\n\nPlease check that the service is running and that TCP port 9993 can be contacted via 127.0.0.1."
            );
        }
        _ => {
            let name = if matches!(command, Command::ListBonds) {
                "listbonds"
            } else {
                "bond"
            };
            return write_status_failure(out, name, status, body);
        }
    }
    writeln!(out)
}

pub fn print_list(out: &mut impl Write, peers: &[Value]) -> io::Result<()> {
    writeln!(
        out,
        "    <peer>                        <bondtype>     <links>"
    )?;
    let mut bonds = peers
        .iter()
        .filter(|peer| peer["isBonded"].as_bool() == Some(true))
        .peekable();
    if bonds.peek().is_none() {
        return writeln!(out, "      NONE\t\t\t\tNONE\t    NONE       NONE");
    }
    for peer in bonds {
        let policy = field(&peer["bondingPolicyStr"]);
        let policy = if policy == "-" { "none" } else { &policy };
        writeln!(
            out,
            "{:>10}  {policy:>32}         {}/{}",
            field(&peer["address"]),
            number(&peer["numAliveLinks"]),
            number(&peer["numTotalLinks"]),
        )?;
    }
    Ok(())
}

pub fn print_details(out: &mut impl Write, peer: &str, details: &Value) -> io::Result<()> {
    writeln!(out, "Peer                   : {peer}")?;
    writeln!(
        out,
        "Bond                   : {}",
        field(&details["bondingPolicyStr"])
    )?;
    writeln!(
        out,
        "Link Select Method     : {}",
        number(&details["linkSelectMethod"])
    )?;
    writeln!(
        out,
        "Links                  : {}/{}",
        number(&details["numAliveLinks"]),
        number(&details["numTotalLinks"])
    )?;
    for (label, property) in [
        ("Failover Interval (ms)", "failoverInterval"),
        ("Up Delay (ms)", "upDelay"),
        ("Down Delay (ms)", "downDelay"),
        ("Packets Per Link", "packetsPerLink"),
    ] {
        writeln!(out, "{label:<23}: {}", number(&details[property]))?;
    }

    let Some(paths) = details["paths"].as_array() else {
        return Ok(());
    };
    let rule = "-".repeat(120);
    writeln!(
        out,
        "\nidx                  interface                                                  path               socket             local port\n{rule}"
    )?;
    for (index, path) in paths.iter().enumerate() {
        writeln!(
            out,
            "{index:>2}: {:>26} {:>51} {:016x} {:>12}",
            field(&path["ifname"]),
            field(&path["address"]),
            number(&path["localSocket"]),
            number(&path["localPort"]),
        )?;
    }

    writeln!(
        out,
        "\nidx     lat      pdv    capacity    qual      rx_age      tx_age  eligible  bonded   flows\n{rule}"
    )?;
    for (index, path) in paths.iter().enumerate() {
        writeln!(
            out,
            "{index:>2}: {:>8.2} {:>8.2} {:>10} {:>7.4} {:>11} {:>11} {:>9} {:>7} {:>7}",
            path["latencyMean"].as_f64().unwrap_or_default(),
            path["latencyVariance"].as_f64().unwrap_or_default(),
            number(&path["givenLinkSpeed"]),
            path["relativeQuality"].as_f64().unwrap_or_default(),
            number(&path["lastInAge"]) as i32,
            number(&path["lastOutAge"]) as i32,
            number(&path["eligible"]),
            number(&path["bonded"]),
            number(&path["assignedFlowCount"]),
        )?;
    }
    Ok(())
}

fn number(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_i64().map(|number| number as u64))
        .or_else(|| value.as_bool().map(u64::from))
        .unwrap_or_default()
}
