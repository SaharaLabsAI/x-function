from crypto_agent_client import CryptoAgentClient, print_execution_details, hash_execution
import requests

def main():
    print("=" * 60)
    print("Verifiable Query with TEE Attestation")
    print("=" * 60)
    
    try:
        # Create verifiable session
        print("\nCreating verifiable session...")
        client = CryptoAgentClient()
        print(f"User Public Key: {client.public_key_bytes.hex()}")
        
        session_id, session_quote = client.create_session(verifiable=True)
        i = 0
        
        while True:
            # Multiple queries to test
            query = input("\nEnter your query (or 'exit' to quit): ")
            if query.lower() == 'exit':
                break
            else:
                # You can modify this to track multiple queries if needed
                print(f"\n{i}. Query: {query}")
                print("-" * 60)
                
                try:
                    result = client.query_agent(query, verifiable=True)
                    print(f"Response: {result['response']}")
                    print(f"Compliance: {result['compliance']['compliant']}")
                    print(f"Compliance reason: {result['compliance']['reason']}")
                    print(f"Quote length: {len(result['quote'])} chars")
                    
                    # Print execution details
                    print(f"\nExecution Details:")
                    print_execution_details(result['execution'])
                    
                    # Verify hash
                    print(f"\nHash Verification:")
                    computed_hash = hash_execution(result['execution'])
                    matches = computed_hash == result['execution_hash']
                    print(f"  Server hash:   {result['execution_hash']}")
                    print(f"  Computed hash: {computed_hash}")
                
                    
                    if not matches:
                        print(f"  WARNING: Hash mismatch indicates execution was tampered with!")
                    i += 1
                except Exception as e:
                    print(f"Error: {e}")
                    import traceback
                    traceback.print_exc()

    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    try:
        main()
    except requests.exceptions.ConnectionError:
        print("\nError: Could not connect to hypervisor. Make sure it's running.")
        print("Start it with: cargo run --bin hypervisor")
    except Exception as e:
        print(f"\nError: {e}")
        import traceback
        traceback.print_exc()