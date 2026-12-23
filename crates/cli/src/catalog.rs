//! `torngat catalog`: what the platform has for every project to use.

use clap::Subcommand;
use torngat_api::Name;

use crate::common::{parse, parse_name, print_json, show_list};
use crate::http::Client;
use crate::{Cli, output};

#[derive(Subcommand, Debug)]
pub(crate) enum CatalogCmd {
    /// Images that boot disks can be made from (`instance create --image NAME --platform-image`)
    Images(One),
    /// Volume types, with what a disk of each may do
    VolumeTypes(One),
    /// Provider networks that a network of a project can name
    Networks(One),
}

#[derive(clap::Args, Debug)]
pub(crate) struct One {
    /// Print this one whole, instead of the list
    #[arg(value_parser = parse_name)]
    name: Option<Name>,
    /// An organization that you have a role on itself, not on a project only: the catalog is the same in each
    #[arg(long, value_parser = parse_name)]
    org: Name,
}

pub(crate) async fn catalog(c: &Client, cli: &Cli, cmd: &CatalogCmd) -> Result<(), String> {
    let (kind, one, columns) = match cmd {
        CatalogCmd::Images(one) => ("catalog/images", one, &output::CATALOG_IMAGES),
        CatalogCmd::VolumeTypes(one) => ("catalog/volumeTypes", one, &output::CATALOG_VOLUME_TYPES),
        CatalogCmd::Networks(one) => ("catalog/networks", one, &output::CATALOG_NETWORKS),
    };
    let path = format!("/v1/orgs/{}/{kind}", one.org);
    let Some(name) = &one.name else {
        return show_list(c, cli, &path, columns).await;
    };
    let found = c.request("GET", &format!("{path}/{name}"), None).await?;
    print_json(&parse(&found)?);
    Ok(())
}
