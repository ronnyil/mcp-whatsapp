package approval

import (
	"context"
	"database/sql"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sealjay/mcp-whatsapp/internal/client"
	"github.com/sealjay/mcp-whatsapp/internal/ratelimit"
)

func dinner() client.Poll {
	return client.Poll{Question: "מתי ארוחה?", Options: []string{"שישי", "שבת <b>"}, SelectableCount: 2}
}

func (e *env) requestPoll(to string, p client.Poll) string {
	e.t.Helper()
	msg, err := e.m.RequestPoll(context.Background(), to, p)
	if err != nil {
		e.t.Fatalf("RequestPoll: %v", err)
	}
	if !strings.HasPrefix(msg, "NOT SENT YET") {
		e.t.Fatalf("unexpected tool text %q", msg)
	}
	return idRe.FindStringSubmatch(msg)[1]
}

func TestApprovedPollSendsExactlyWhatWasShown(t *testing.T) {
	e := newEnv(t)
	var bypass bool
	e.sender.onSend = func(ctx context.Context) { bypass = ratelimit.BypassFromContext(ctx) }
	id := e.requestPoll(spouse, dinner())
	if len(e.sender.polls) != 0 {
		t.Fatal("RequestPoll sent something")
	}
	_, page, _ := e.get("/a/"+id, e.jwt(approveAUD))
	for _, want := range []string{"Send WhatsApp poll?", spouseJID, "מתי ארוחה?", "<pre>שישי</pre>", "<pre>שבת &lt;b&gt;</pre>", "up to 2"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q:\n%s", want, page)
		}
	}
	tok := e.tokenFor(id)
	for i := 0; i < 2; i++ { // the second is a browser refresh
		if c := e.post(id, "approve", tok, e.jwt(approveAUD), nil); c != http.StatusSeeOther {
			t.Fatalf("approve: %d", c)
		}
	}
	if want := []sentPoll{{spouseJID, dinner()}}; !reflect.DeepEqual(e.sender.polls, want) || e.sender.count() != 0 {
		t.Fatalf("polls %+v, texts %+v", e.sender.polls, e.sender.calls)
	}
	if bypass {
		t.Error("approved poll bypassed the rate limiter")
	}
	if s := e.status(id); s != StatusSent {
		t.Fatalf("status %s", s)
	}
}

func TestPollRecipientRules(t *testing.T) {
	e := newEnv(t)
	e.open(writePolicyAuto(t, e.dir, spouseEntry, `{"name":"//TODO:","id":"`+familyGroup+`"}`))
	if _, err := e.m.RequestPoll(context.Background(), "972509999999", dinner()); err == nil {
		t.Error("poll to a recipient off the allowlist accepted")
	}
	msg, err := e.m.RequestPoll(context.Background(), familyGroup, dinner())
	if err != nil || !strings.HasPrefix(msg, "SENT") || !strings.Contains(msg, "MSGID") || !strings.Contains(msg, familyGroup) {
		t.Fatalf("auto recipient: %q, %v", msg, err)
	}
	if want := []sentPoll{{familyGroup, dinner()}}; !reflect.DeepEqual(e.sender.polls, want) {
		t.Fatalf("polls %+v", e.sender.polls)
	}
}

func TestPollValidation(t *testing.T) {
	e := newEnv(t)
	many := strings.Split("a b c d e f g h i j k l m", " ")
	for name, p := range map[string]client.Poll{
		"no question":     {Question: "  ", Options: []string{"a", "b"}},
		"long question":   {Question: strings.Repeat("ש", 256), Options: []string{"a", "b"}},
		"one option":      {Question: "q", Options: []string{"a"}},
		"13 options":      {Question: "q", Options: many},
		"empty option":    {Question: "q", Options: []string{"a", " "}},
		"long option":     {Question: "q", Options: []string{"a", strings.Repeat("x", 101)}},
		"duplicate":       {Question: "q", Options: []string{"a", "a "}},
		"count too big":   {Question: "q", Options: []string{"a", "b"}, SelectableCount: 3},
		"count too small": {Question: "q", Options: []string{"a", "b"}, SelectableCount: -1},
	} {
		if _, err := e.m.RequestPoll(context.Background(), spouse, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	id := e.requestPoll(spouse, client.Poll{Question: "q", Options: []string{"a", "b"}})
	if r, _ := e.m.Load(context.Background(), id); r.Poll.SelectableCount != 1 {
		t.Errorf("default selectable count %d, want 1", r.Poll.SelectableCount)
	}
}

func TestPollTextIsPurged(t *testing.T) {
	e := newEnv(t)
	rejected := e.requestPoll(spouse, dinner())
	e.post(rejected, "reject", e.tokenFor(rejected), e.jwt(approveAUD), nil)
	expired := e.requestPoll(spouse, dinner())
	later := time.Now().Add(2 * time.Hour)
	e.m.SetClock(func() time.Time { return later })
	e.m.Cleanup()
	for _, id := range []string{rejected, expired} {
		if r, err := e.m.Load(context.Background(), id); err != nil || r.Body != "" || r.Poll != nil {
			t.Errorf("poll text kept: %+v %v", r, err)
		}
	}
}

// The live server already has an approvals.db without the poll column.
func TestOpenUpgradesExistingDatabase(t *testing.T) {
	e := newEnv(t)
	id := e.request(spouse, "old text")
	e.srv.Close()
	_ = e.m.Close()
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(e.dir, "approvals.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE requests DROP COLUMN poll`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	e.open(writePolicy(t, e.dir, spouseEntry))
	if r, err := e.m.Load(context.Background(), id); err != nil || r.Body != "old text" || r.Poll != nil {
		t.Fatalf("old request after upgrade: %+v %v", r, err)
	}
	e.requestPoll(spouse, dinner())
}
