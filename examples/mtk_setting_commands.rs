//! Export real host command bytes for firmware execution tests; no drive access.
use freemkv_unlock::firmware::{Feature, REGION_DVD_BASE, REGION_FREE, SPEED_MAX, build_set_cdb};

fn main() {
    let mut commands = vec![
        (
            "speed_max".to_owned(),
            build_set_cdb(Feature::Speed, SPEED_MAX),
        ),
        (
            "region_free".to_owned(),
            build_set_cdb(Feature::Region, REGION_FREE),
        ),
    ];
    for region in 1..=8 {
        commands.push((
            format!("dvd_{region}"),
            build_set_cdb(Feature::Region, REGION_DVD_BASE + region),
        ));
    }
    println!("{}", serde_json::to_string(&commands).unwrap());
}
