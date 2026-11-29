//go:build !unix

package agent

import "context"

func prepareNormaBase() {}

func shareNormaSession(context.Context, string) {}
