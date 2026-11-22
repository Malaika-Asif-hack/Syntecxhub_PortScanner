# Java Port Scanner

A Java networking project by Malaika Asif for the Syntecxhub cybersecurity internship. It uses a thread pool to make concurrent TCP connection attempts and records results for the ports tested.

## Source and build

The implementation is contained in [AdvancedPortScanner.java](AdvancedPortScanner.java) and uses the Java standard library. Compile from the repository root with a JDK installed.

```sh
javac AdvancedPortScanner.java
```

## Interpreting results

A successful TCP connection indicates that a port accepted a connection at the time of the check. Service names and banners are identification clues. The terminal summary and optional report record observations from that run.
