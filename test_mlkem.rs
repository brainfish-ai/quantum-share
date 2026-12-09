// Quick test to understand ml-kem 0.3 API
use ml_kem::MlKem768;

fn main() {
    // Try to generate a keypair
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem768::generate(&mut rng);
    
    println!("Generated keypair");
    println!("EK type: {:?}", std::any::type_name_of_val(&ek));
    println!("DK type: {:?}", std::any::type_name_of_val(&dk));
    
    // Try encapsulation
    let result = ek.encapsulate(&mut rng);
    println!("Encapsulate result: {:?}", std::any::type_name_of_val(&result));
}
