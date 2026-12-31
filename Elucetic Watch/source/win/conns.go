package win

// Conn is one TCP connection of this PC.
type Conn struct {
	To     string // the other side
	Port   int    // the port there, or, when In, the one here
	Prog   string
	In     bool // the other side came to a port that is open here
	Closed bool // it was there a moment ago
}
