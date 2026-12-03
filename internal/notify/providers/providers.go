// Package providers lists every built-in notifier.
package providers

import (
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify/slack"
)

// All returns the built-in notifier providers. To add one, append a line
// here; its "kusabi notify <name>" command is generated automatically.
func All() []notify.Provider {
	return []notify.Provider{
		slack.Provider{},
	}
}
