// Minimal test to understand ml-kem API
use ml_kem::{Encapsulate, MlKem768};

fn main() {
    let (dk, ek) = MlKem768::generate(&mut rand_core::OsRng);
    println!("Generated keys!");
    
    let (ct, ss) = ek.encapsulate(&mut rand_core::OsRng);
    println!("Encapsulated!");
    
    println!("Success");
}
