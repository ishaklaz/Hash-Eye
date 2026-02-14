#!/usr/bin/env python3
"""
HashEye - Advanced hash type detection and analysis tool
Detects hash types, analyzes patterns, and provides security insights.
Powered by Isaac Security Labs
"""

import argparse
import base64
import json
import math
import re
import sys


# ANSI color codes for terminal output
class Colors:
    """ANSI escape codes for colored terminal output"""
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'
    RESET = '\033[0m'


def is_hex_string(s):
    """
    Check if a string contains only hexadecimal characters.
    
    Args:
        s (str): String to validate
        
    Returns:
        bool: True if string is valid hex, False otherwise
    """
    return bool(re.match(r'^[0-9a-fA-F]+$', s))


def is_base64_string(s):
    """
    Check if a string appears to be Base64 encoded.
    
    Args:
        s (str): String to validate
        
    Returns:
        bool: True if string appears to be Base64, False otherwise
    """
    try:
        # Base64 characters: A-Z, a-z, 0-9, +, /, = (padding)
        if re.match(r'^[A-Za-z0-9+/]+=*$', s):
            # Try to decode it
            decoded = base64.b64decode(s, validate=True)
            return True
    except:
        pass
    return False


def calculate_entropy(hash_string):
    """
    Calculate Shannon entropy of the hash string.
    Higher entropy indicates more randomness.
    
    Args:
        hash_string (str): The hash string to analyze
        
    Returns:
        float: Entropy value (0-8 for hex strings)
    """
    if not hash_string:
        return 0.0
    
    # Count character frequencies
    char_counts = {}
    for char in hash_string.lower():
        char_counts[char] = char_counts.get(char, 0) + 1
    
    # Calculate entropy
    length = len(hash_string)
    entropy = 0.0
    for count in char_counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    
    return entropy


def analyze_pattern(hash_string):
    """
    Analyze patterns in the hash string.
    
    Args:
        hash_string (str): The hash string to analyze
        
    Returns:
        dict: Pattern analysis results
    """
    lower = hash_string.lower()
    upper = hash_string.upper()
    
    has_lowercase = any(c.islower() for c in hash_string)
    has_uppercase = any(c.isupper() for c in hash_string)
    is_all_lowercase = hash_string.islower()
    is_all_uppercase = hash_string.isupper()
    
    # Check for repeating patterns
    repeating_chars = []
    for i in range(len(hash_string) - 2):
        if hash_string[i] == hash_string[i+1] == hash_string[i+2]:
            repeating_chars.append(hash_string[i])
    
    # Check for sequential patterns
    sequential = False
    for i in range(len(hash_string) - 2):
        if hash_string[i:i+3].isdigit():
            nums = [int(c) for c in hash_string[i:i+3]]
            if nums == list(range(nums[0], nums[0]+3)) or nums == list(range(nums[0], nums[0]-3, -1)):
                sequential = True
                break
    
    return {
        'case_mixed': has_lowercase and has_uppercase,
        'case_lower': is_all_lowercase,
        'case_upper': is_all_uppercase,
        'repeating_chars': list(set(repeating_chars)),
        'has_sequential': sequential
    }


def assess_security(hash_types, entropy, length):
    """
    Assess the security level of the hash.
    
    Args:
        hash_types (list): Detected hash types
        entropy (float): Entropy value
        length (int): Hash length
        
    Returns:
        tuple: (security_level, recommendation)
    """
    # Check hash algorithm security
    weak_algorithms = ['MD5', 'NTLM', 'SHA1']
    medium_algorithms = ['SHA224', 'SHA256']
    strong_algorithms = ['SHA384', 'SHA512']
    
    is_weak = any(alg in ' '.join(hash_types) for alg in weak_algorithms)
    is_medium = any(alg in ' '.join(hash_types) for alg in medium_algorithms)
    is_strong = any(alg in ' '.join(hash_types) for alg in strong_algorithms)
    
    if is_weak:
        level = "Weak"
        recommendation = "Consider upgrading to SHA-256 or SHA-512"
    elif is_medium:
        level = "Moderate"
        recommendation = "Adequate for most use cases"
    elif is_strong:
        level = "Strong"
        recommendation = "Excellent security level"
    else:
        level = "Unknown"
        recommendation = "Unable to assess"
    
    # Adjust based on entropy (low entropy might indicate weak hashing)
    if entropy < 3.0:
        level = "Weak"
        recommendation = "Low entropy detected - possible weak hash"
    
    return level, recommendation


def detect_hash_type(hash_string):
    """
    Detect the hash type based on length, format, and patterns.
    
    Args:
        hash_string (str): The hash string to analyze
        
    Returns:
        dict: Hash information including types, format, and additional details
    """
    length = len(hash_string)
    is_hex = is_hex_string(hash_string)
    is_b64 = is_base64_string(hash_string) if not is_hex else False
    
    result = {
        'hash': hash_string,
        'length': length,
        'format': 'hex' if is_hex else ('base64' if is_b64 else 'unknown'),
        'types': [],
        'entropy': calculate_entropy(hash_string),
        'pattern': analyze_pattern(hash_string)
    }
    
    if not is_hex and not is_b64:
        result['types'] = ['Unknown / Not a valid hash format']
        return result
    
    # Hex hash detection
    if is_hex:
        hash_types = {
            32: ['MD5', 'NTLM (possible)', 'LM Hash (possible)'],
            40: ['SHA1', 'RIPEMD-160'],
            56: ['SHA224'],
            64: ['SHA256', 'SHA3-256', 'Blake2b-256', 'RIPEMD-256'],
            96: ['SHA384'],
            128: ['SHA512', 'SHA3-512', 'Blake2b-512'],
            80: ['SHA1 (double)'],
            48: ['Tiger-192'],
            60: ['SHA-224 (with salt)'],
            72: ['SHA-256 (with salt)'],
        }
        result['types'] = hash_types.get(length, ['Unknown hex hash'])
    
    # Base64 hash detection (common lengths)
    elif is_b64:
        # Base64 encoding increases length by ~33%
        decoded_length = len(base64.b64decode(hash_string))
        b64_types = {
            24: ['bcrypt (possible)', 'scrypt (possible)'],
            44: ['bcrypt', 'scrypt'],
            60: ['Argon2 (possible)'],
            86: ['bcrypt'],
        }
        result['types'] = b64_types.get(length, [f'Base64 encoded hash (decoded: {decoded_length} bytes)'])
    
    return result


def format_output_json(hash_info):
    """
    Format output as JSON.
    
    Args:
        hash_info (dict): Hash information dictionary
    """
    security_level, recommendation = assess_security(
        hash_info['types'],
        hash_info['entropy'],
        hash_info['length']
    )
    
    output = {
        'hash': hash_info['hash'],
        'length': hash_info['length'],
        'format': hash_info['format'],
        'types': hash_info['types'],
        'entropy': round(hash_info['entropy'], 4),
        'security_level': security_level,
        'recommendation': recommendation,
        'pattern_analysis': hash_info['pattern']
    }
    
    print(json.dumps(output, indent=2))


def format_output(hash_info, show_details=True):
    """
    Format and display the hash detection result with colors.
    
    Args:
        hash_info (dict): Hash information dictionary
        show_details (bool): Whether to show detailed analysis
    """
    security_level, recommendation = assess_security(
        hash_info['types'],
        hash_info['entropy'],
        hash_info['length']
    )
    
    # Header
    print(f"\n{Colors.BOLD}{Colors.CYAN}[+]{Colors.RESET} {Colors.BOLD}HashEye Result{Colors.RESET}")
    print(f"{Colors.CYAN}{'-' * 50}{Colors.RESET}\n")
    
    # Hash value
    print(f"{Colors.BOLD}Hash{Colors.RESET}           : {Colors.GREEN}{hash_info['hash']}{Colors.RESET}")
    
    # Length
    print(f"{Colors.BOLD}Length{Colors.RESET}         : {Colors.YELLOW}{hash_info['length']}{Colors.RESET}")
    
    # Format
    format_color = Colors.GREEN if hash_info['format'] != 'unknown' else Colors.RED
    print(f"{Colors.BOLD}Format{Colors.RESET}         : {format_color}{hash_info['format'].upper()}{Colors.RESET}")
    
    # Type(s)
    type_str = ' / '.join(hash_info['types'])
    print(f"{Colors.BOLD}Type(s){Colors.RESET}        : {Colors.BLUE}{type_str}{Colors.RESET}")
    
    if show_details:
        # Entropy
        entropy_color = Colors.GREEN if hash_info['entropy'] > 3.5 else Colors.YELLOW if hash_info['entropy'] > 2.5 else Colors.RED
        print(f"{Colors.BOLD}Entropy{Colors.RESET}        : {entropy_color}{hash_info['entropy']:.4f}{Colors.RESET}")
        
        # Security Level
        sec_color = Colors.GREEN if security_level == "Strong" else Colors.YELLOW if security_level == "Moderate" else Colors.RED
        print(f"{Colors.BOLD}Security Level{Colors.RESET} : {sec_color}{security_level}{Colors.RESET}")
        
        # Recommendation
        print(f"{Colors.BOLD}Recommendation{Colors.RESET} : {Colors.CYAN}{recommendation}{Colors.RESET}")
        
        # Pattern Analysis
        pattern = hash_info['pattern']
        if pattern['repeating_chars'] or pattern['has_sequential']:
            print(f"\n{Colors.BOLD}{Colors.MAGENTA}Pattern Analysis:{Colors.RESET}")
            if pattern['repeating_chars']:
                print(f"  {Colors.YELLOW}⚠{Colors.RESET} Repeating characters detected: {', '.join(pattern['repeating_chars'])}")
            if pattern['has_sequential']:
                print(f"  {Colors.YELLOW}⚠{Colors.RESET} Sequential pattern detected")
    
    # Footer
    print(f"\n{Colors.CYAN}{'-' * 50}{Colors.RESET}")
    print(f"{Colors.CYAN}Powered by {Colors.BOLD}Isaac Security Labs{Colors.RESET}{Colors.CYAN}{Colors.RESET}\n")


def process_hash(hash_string, json_output=False, show_details=True):
    """
    Process a single hash string.
    
    Args:
        hash_string (str): Hash string to analyze
        json_output (bool): Output in JSON format
        show_details (bool): Show detailed analysis
        
    Returns:
        dict: Hash information dictionary
    """
    hash_string = hash_string.strip()
    
    # Detect hash type and analyze
    hash_info = detect_hash_type(hash_string)
    
    # Validate if it's a known format
    if hash_info['format'] == 'unknown':
        if json_output:
            error_output = {
                'error': 'Unknown / Not a valid hash format',
                'hash': hash_string
            }
            print(json.dumps(error_output, indent=2))
        else:
            print(f"\n{Colors.RED}[!]{Colors.RESET} {Colors.RED}Unknown / Not a valid hash format{Colors.RESET}\n")
        return None
    
    # Display result
    if json_output:
        format_output_json(hash_info)
    else:
        format_output(hash_info, show_details)
    
    return hash_info


def main():
    """Main function to handle CLI arguments and hash detection."""
    parser = argparse.ArgumentParser(
        description='HashEye - Advanced hash type detection and analysis tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Single hash analysis
  python3 hasheye.py 5d41402abc4b2a76b9719d911017c592
  
  # JSON output
  python3 hasheye.py 5d41402abc4b2a76b9719d911017c592 --json
  
  # Batch processing from file
  python3 hasheye.py --file hashes.txt
  
  # Simple output (no details)
  python3 hasheye.py 5d41402abc4b2a76b9719d911017c592 --simple
  
  # Multiple hashes
  python3 hasheye.py hash1 hash2 hash3

Powered by Isaac Security Labs
        '''
    )
    
    parser.add_argument(
        'hash',
        nargs='*',
        help='Hash string(s) to analyze'
    )
    
    parser.add_argument(
        '-j', '--json',
        action='store_true',
        help='Output results in JSON format'
    )
    
    parser.add_argument(
        '-f', '--file',
        type=str,
        help='Read hashes from a file (one per line)'
    )
    
    parser.add_argument(
        '-s', '--simple',
        action='store_true',
        help='Show simplified output without detailed analysis'
    )
    
    parser.add_argument(
        '-v', '--version',
        action='version',
        version='HashEye 2.0 - Powered by Isaac Security Labs'
    )
    
    args = parser.parse_args()
    
    # Determine input source
    hashes_to_process = []
    
    if args.file:
        try:
            with open(args.file, 'r', encoding='utf-8') as f:
                hashes_to_process = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"\n{Colors.RED}[!]{Colors.RESET} File not found: {args.file}\n")
            sys.exit(1)
        except Exception as e:
            print(f"\n{Colors.RED}[!]{Colors.RESET} Error reading file: {e}\n")
            sys.exit(1)
    elif args.hash:
        hashes_to_process = args.hash
    else:
        parser.print_usage()
        print(f"\n{Colors.RED}Error:{Colors.RESET} No hash string provided.\n")
        print(f"Use {Colors.CYAN}-h{Colors.RESET} or {Colors.CYAN}--help{Colors.RESET} for usage information.")
        sys.exit(1)
    
    # Process hashes
    if len(hashes_to_process) == 0:
        print(f"\n{Colors.RED}[!]{Colors.RESET} No valid hashes to process.\n")
        sys.exit(1)
    
    # Batch processing
    if len(hashes_to_process) > 1 and not args.json:
        print(f"\n{Colors.BOLD}{Colors.CYAN}[+]{Colors.RESET} {Colors.BOLD}Processing {len(hashes_to_process)} hash(es)...{Colors.RESET}\n")
    
    results = []
    for i, hash_str in enumerate(hashes_to_process, 1):
        if len(hashes_to_process) > 1 and not args.json:
            if i > 1:
                print()  # Add spacing between results
            print(f"{Colors.CYAN}{'=' * 50}{Colors.RESET}")
            print(f"{Colors.BOLD}Hash {i}/{len(hashes_to_process)}{Colors.RESET}")
            print(f"{Colors.CYAN}{'=' * 50}{Colors.RESET}")
        
        result = process_hash(
            hash_str,
            json_output=args.json,
            show_details=not args.simple
        )
        
        if result:
            results.append(result)
    
    # Summary for batch processing
    if len(hashes_to_process) > 1 and not args.json and not args.simple:
        print(f"\n{Colors.CYAN}{'=' * 50}{Colors.RESET}")
        print(f"{Colors.BOLD}Summary:{Colors.RESET} Processed {len(results)}/{len(hashes_to_process)} hash(es) successfully")
        print(f"{Colors.CYAN}{'=' * 50}{Colors.RESET}\n")


if __name__ == '__main__':
    main()

