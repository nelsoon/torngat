//! `torngat group`, and what names a group of local users: the real binary against the real API.

use std::sync::Arc;

use super::user::{STILL_USED, Users};
use super::*;

impl Users {
    /// Makes the group `name` of `acme`: its uid.
    pub(super) async fn group(&self, name: &str) -> String {
        let made = self.ok(&format!("group create acme/{name}")).await.json();
        made["metadata"]["uid"].as_str().unwrap().to_owned()
    }
}

/// A group from its creation to the delete, by each command.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_is_managed_by_the_commands() {
    let u = Users::new().await;
    let marie = u.create("marie").await;
    let o = u.ok("group create acme/dev --display-name Dev").await;
    let uid = o.json()["metadata"]["uid"].as_str().unwrap().to_owned();
    assert_eq!(o.json()["spec"]["display_name"], "Dev");

    let o = u.ok("group add-member acme/dev marie").await;
    assert_eq!(o.json()["status"]["member_count"], 1);
    // The group has no role.
    assert_eq!(o.stderr, IN_ACME);
    let list = u.ok("group list --org acme").await.stdout;
    let row: Vec<_> = list.lines().nth(1).unwrap().split_whitespace().collect();
    assert_eq!(row, ["dev", &uid, "1", "Dev"], "{list}");
    let list = u.ok("group list-members acme/dev").await.stdout;
    let row: Vec<_> = list.lines().nth(1).unwrap().split_whitespace().collect();
    assert_eq!(row, ["marie", &marie], "{list}");

    let o = u.ok("group update acme/dev --display-name D").await;
    assert_eq!(o.json()["spec"]["display_name"], "D");
    let o = u.ok("group rename acme/dev developers").await;
    assert_eq!(o.json()["metadata"]["uid"], uid);
    assert_eq!(u.run("group get acme/dev").await.code, 1);

    let delete = "group delete acme/developers --confirm developers";
    let o = u.run(delete).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("member"), "{}", o.stderr);
    let o = u.ok("group remove-member acme/developers marie").await;
    assert_eq!(o.json()["status"]["member_count"], 0);
    let o = u.run("group delete acme/developers").await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("--confirm developers"), "{}", o.stderr);
    u.ok("group show acme/developers").await;
    u.ok(delete).await;
    assert_eq!(u.run("group get acme/developers").await.code, 1);
    u.end().await;
}

/// What names a group of local users takes its name and sends the uid.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_of_local_users_is_named_by_its_name() {
    let u = Users::new().await;
    u.create("marie").await;
    let (dev, ops) = (u.group("dev").await, u.group("ops").await);

    let o = u.ok("access grant viewer group:local/dev --org acme").await;
    assert_eq!(o.json()["spec"]["principal"]["id"], *dev);
    // A user of that name is not a group of it.
    let o = u
        .run("access grant viewer group:local/marie --org acme")
        .await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("looked for by its name"), "{}", o.stderr);

    let add =
        "access eligible add --org acme --role viewer --group local/dev --approver group:local/ops";
    let spec = &u.ok(add).await.json()["spec"];
    assert_eq!(
        (&spec["principal"]["id"], &spec["approvers"][0]["id"]),
        (&json!(dev), &json!(ops))
    );
    let rule = "deny-rule create acme/stop --whole-org --for group:local/dev --except group:local/ops \
                --permission storage.volumes.delete";
    let spec = &u.ok(rule).await.json()["spec"];
    assert_eq!(
        (&spec["principals"][0]["id"], &spec["except"][0]["id"]),
        (&json!(dev), &json!(ops))
    );
    u.end().await;
}

/// Whoever has a code of the user gets what the group has: it is said before the user is put in, and only of a
/// group that has `admin` on the organization or leads to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_of_who_is_put_into_an_admin_group_is_warned_of() {
    let u = Users::new().await;
    for name in ["marie", "bob"] {
        u.create(name).await;
    }
    // It ends the code.
    u.ok("user disable acme/bob").await;
    for name in ["admins", "asks", "approves", "dev"] {
        u.group(name).await;
    }
    u.ok("access grant admin group:local/admins --org acme")
        .await;
    u.ok("access grant viewer group:local/dev --org acme").await;
    u.ok("access eligible add --org acme --role admin --group local/asks --approver group:local/approves")
        .await;

    for (group, gets) in [
        ("admins", Some("becomes administrator")),
        ("asks", Some("can become administrator")),
        ("approves", Some("can make somebody administrator")),
        ("dev", None),
    ] {
        let line = format!("group add-member acme/{group} marie");
        // The answer is lost: it was said before.
        let lost =
            u.e.api_failing(Arc::new(|method, _, _| (method == "POST").then_some(503)));
        let args: Vec<_> = line.split(' ').collect();
        let o = u.e.exec(&args, "key", &lost.await).await;
        assert_eq!(o.code, 1);
        for o in [o, u.ok(&line).await] {
            let Some(gets) = gets else {
                assert!(!o.stderr.contains("warning"), "{}", o.stderr);
                continue;
            };
            let warning = format!("can still be used: whoever has it {gets} of acme");
            assert!(o.stderr.contains(&warning), "{}", o.stderr);
            let advice = "take the membership away first";
            assert!(o.stderr.contains(advice), "{}", o.stderr);
        }
        let o = u.ok(&format!("group add-member acme/{group} bob")).await;
        assert!(!o.stderr.contains(STILL_USED), "{}", o.stderr);
    }

    // Nobody could look: that is said, and the user is put in.
    let line = ["group", "add-member", "acme/dev", "marie"];
    for unseen in ["/users/marie", "/roleBindings", "/eligibilities"] {
        let o = u.ok("group remove-member acme/dev marie").await;
        assert_eq!(o.stderr, IN_ACME);
        let api = u.e.api_failing(Arc::new(move |_, path, _| {
            path.ends_with(unseen).then_some(403)
        }));
        let o = u.e.exec(&line, "key", &api.await).await;
        assert_eq!(o.code, 0, "{unseen}: {}", o.stderr);
        assert_eq!(o.json()["status"]["member_count"], 2, "{unseen}");
        let said = o.stderr.matches("it could not be checked").count();
        assert_eq!(said, 1, "{unseen}: {}", o.stderr);
    }

    // Of a name that nobody has, only the API's refusal is there.
    let o = u.run("group add-member acme/admins mari").await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("no local user"), "{}", o.stderr);
    assert!(!o.stderr.contains("warning"), "{}", o.stderr);
    u.end().await;
}

/// The only one who has `admin`, by a group, is taken out only by whoever says that they know it.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_admin_leaves_a_group_only_when_that_is_acknowledged() {
    let u = Users::new().await;
    u.create("marie").await;
    u.group("admins").await;
    u.ok("group add-member acme/admins marie").await;
    u.ok("access grant admin group:local/admins --org acme")
        .await;
    let line = "group remove-member acme/admins marie";
    let o = u.run(line).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("WOULD_LOCK_OUT"), "{}", o.stderr);
    let o = u.ok(&format!("{line} --acknowledge-lock-out")).await;
    assert_eq!(o.json()["status"]["member_count"], 0);
    u.end().await;
}
