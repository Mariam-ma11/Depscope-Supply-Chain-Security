package sourceprep

import (
    "context"
    "errors"
    "strings"
)

// Ancestry visits each reachable parent only once, including merges. The
// selected commit remains the sole root. Unmerged refs are outside this scope.
func (a *Acquirer) Ancestry(ctx context.Context, r Request, token string, limit int) ([]string, bool, error) {
    owner, repo, err := validate(r)
    bad := errors.New("history evidence unavailable")
    if err != nil || !shaRE.MatchString(r.Commit) || limit < 1 || limit > 32 || len(token)>4096 || strings.ContainsAny(token,"\r\n") {return nil,false,bad}
    base := "https://api.github.com/repos/"+owner+"/"+repo+"/commits/"
    root := strings.ToLower(r.Commit)
    order := []string{root}
    seen := map[string]bool{root:true}
    parents := map[string][]string{}
    for i:=0;i<len(order);i++ {
        sha:=order[i]
        var doc struct{ SHA string; Parents []struct{ SHA string } }
        if ctx.Err()!=nil || a.getJSON(ctx,base+sha,token,&doc)!=nil || !strings.EqualFold(doc.SHA,sha) || doc.Parents==nil || len(doc.Parents)>32 {return order[1:],false,bad}
        for _,p:=range doc.Parents {
            next:=strings.ToLower(p.SHA)
            if !shaRE.MatchString(next)||next==sha {return order[1:],false,bad}
            parents[sha]=append(parents[sha],next)
            if seen[next] {continue}
            if len(order)>=limit+1 {return order[1:],false,nil}
            seen[next]=true
            order=append(order,next)
        }
    }
    // Repeated parents in a merge DAG are normal, cycles are invalid.
    state:=map[string]int{}
    var valid func(string)bool
    valid=func(s string)bool{
        if state[s]!=0{return state[s]==2}
        state[s]=1
        for _,p:=range parents[s] {if !valid(p){return false}}
        state[s]=2
        return true
    }
    if !valid(root){return nil,false,bad}
    return order[1:],true,nil
}
