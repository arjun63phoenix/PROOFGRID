package chaos

import (
	"context"
	"math/rand"
	"time"
)

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func between(rng *rand.Rand, lo, hi time.Duration) time.Duration {
	return lo + time.Duration(rng.Int63n(int64(hi-lo)))
}

// Nemesis injects one fault at a time ("kill", "partition", "delay") until ctx
// ends, then heals everything. It returns how many faults of each kind it injected.
func Nemesis(ctx context.Context, c *Cluster, kinds []string, rng *rand.Rand, logf func(string, ...any)) map[string]int {
	counts := map[string]int{}
	defer c.Heal()
	for len(kinds) > 0 && sleep(ctx, between(rng, time.Second, 2*time.Second)) {
		kind := kinds[rng.Intn(len(kinds))]
		counts[kind]++
		switch kind {
		case "kill":
			v := rng.Intn(c.N)
			if l, ok := c.Leader(); ok && rng.Intn(2) == 0 {
				v = l // half the time, target the leader
			}
			logf("FAULT kill %s (SIGKILL)", c.ID(v))
			c.KillNode(v)
			sleep(ctx, between(rng, time.Second, 3*time.Second))
			logf("HEAL  restart %s", c.ID(v))
			c.StartNode(v)
		case "partition":
			var group []int
			if l, ok := c.Leader(); ok && rng.Intn(2) == 0 {
				group = []int{l} // isolate the leader
			} else {
				for _, i := range rng.Perm(c.N)[:1+rng.Intn(c.N/2)] { // random minority
					group = append(group, i)
				}
			}
			logf("FAULT partition %v | rest", group)
			c.Partition(group)
			sleep(ctx, between(rng, 2*time.Second, 4*time.Second))
			logf("HEAL  partition")
			c.Heal()
		case "delay":
			d := between(rng, 50*time.Millisecond, 250*time.Millisecond).Round(time.Millisecond)
			logf("FAULT delay %v per hop on all links", d)
			c.SetDelay(d)
			sleep(ctx, 3*time.Second)
			logf("HEAL  delay")
			c.SetDelay(0)
		}
	}
	return counts
}
