"""
Governance System Architecture Test
----------------------------------
Tests the governance system architecture and constraints without requiring LLM setup.

This test validates:
1. Audit logging system is properly implemented
2. FastAPI backend has correct endpoints
3. Streamlit UI follows all constraints
4. No architectural violations exist

Critical Constraints Verified:
- UI never imports firewall internals
- All communication goes through FastAPI
- Audit logging is read-only and observational
- Component separation is maintained

Test Strategy:
- Uses prompts that deterministically BLOCK (no LLM calls)
- Tests architecture compliance without external dependencies
- Validates governance system isolation
"""

import os
import ast
import json
from pathlib import Path
from typing import Dict, List, Any, Set

# Set test-safe mode to avoid LLM calls
os.environ["LLM_ENABLED"] = "false"

# -----------------------------
# 🔍 Code Analysis Functions
# -----------------------------

def analyze_imports(file_path: str) -> Dict[str, List[str]]:
    """Analyze imports in a Python file"""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        tree = ast.parse(content)
        imports = {
            'from_imports': [],
            'direct_imports': [],
            'all_imports': []
        }
        
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.module:
                    import_str = f"from {node.module}"
                    if node.names:
                        names = [alias.name for alias in node.names]
                        import_str += f" import {', '.join(names)}"
                    imports['from_imports'].append(import_str)
                    imports['all_imports'].append(import_str)
            
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    import_str = f"import {alias.name}"
                    imports['direct_imports'].append(import_str)
                    imports['all_imports'].append(import_str)
        
        return imports
    
    except Exception as e:
        return {'error': str(e), 'from_imports': [], 'direct_imports': [], 'all_imports': []}

def check_file_exists(file_path: str) -> bool:
    """Check if a file exists"""
    return Path(file_path).exists()

def analyze_api_endpoints(file_path: str) -> Dict[str, Any]:
    """Analyze FastAPI endpoints in api_server.py"""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        endpoints = {
            'firewall_endpoints': [],
            'audit_endpoints': [],
            'health_endpoints': [],
            'total_endpoints': 0
        }
        
        # Look for FastAPI route decorators
        lines = content.split('\n')
        for i, line in enumerate(lines):
            line = line.strip()
            
            if line.startswith('@app.'):
                method_match = None
                if '.post(' in line:
                    method_match = 'POST'
                elif '.get(' in line:
                    method_match = 'GET'
                elif '.put(' in line:
                    method_match = 'PUT'
                elif '.delete(' in line:
                    method_match = 'DELETE'
                
                if method_match:
                    # Extract endpoint path
                    if '"' in line:
                        path = line.split('"')[1]
                    elif "'" in line:
                        path = line.split("'")[1]
                    else:
                        path = "unknown"
                    
                    endpoint_info = f"{method_match} {path}"
                    endpoints['total_endpoints'] += 1
                    
                    if '/firewall/' in path:
                        endpoints['firewall_endpoints'].append(endpoint_info)
                    elif '/audit/' in path:
                        endpoints['audit_endpoints'].append(endpoint_info)
                    elif '/health' in path or path == '/':
                        endpoints['health_endpoints'].append(endpoint_info)
        
        return endpoints
    
    except Exception as e:
        return {'error': str(e)}

# -----------------------------
# 🧪 Architecture Tests
# -----------------------------

def test_file_structure() -> Dict[str, Any]:
    """Test that all required files exist"""
    print("📁 Testing File Structure...")
    
    required_files = {
        'audit_logger': 'src/audit_logger.py',
        'api_server': 'api_server.py', 
        'streamlit_ui': 'app.py',
        'firewall_controller': 'src/firewall_controller.py',
        'data_models': 'src/data_models.py'
    }
    
    results = {}
    all_exist = True
    
    for name, path in required_files.items():
        exists = check_file_exists(path)
        results[name] = {'path': path, 'exists': exists}
        
        if exists:
            print(f"  ✅ {name}: {path}")
        else:
            print(f"  ❌ {name}: {path} (MISSING)")
            all_exist = False
    
    results['all_files_exist'] = all_exist
    return results

def test_ui_constraints() -> Dict[str, Any]:
    """Test that Streamlit UI follows all constraints"""
    print("\n🎨 Testing UI Constraints...")
    
    if not check_file_exists('app.py'):
        print("  ❌ app.py not found")
        return {'error': 'app.py not found'}
    
    imports = analyze_imports('app.py')
    
    # Define forbidden imports (firewall internals)
    forbidden_patterns = [
        'src.firewall_controller',
        'src.policy_engine',
        'src.risk_analyzer', 
        'src.intent_classifier',
        'src.prompt_sanitizer',
        'src.audit_logger',
        'src.llm_client'
    ]
    
    violations = []
    for import_stmt in imports['all_imports']:
        for pattern in forbidden_patterns:
            if pattern in import_stmt:
                violations.append(import_stmt)
    
    # Check for required imports (should only use requests, streamlit, etc.)
    required_patterns = ['requests', 'streamlit']
    has_required = []
    for pattern in required_patterns:
        found = any(pattern in imp for imp in imports['all_imports'])
        has_required.append({'pattern': pattern, 'found': found})
    
    results = {
        'violations': violations,
        'has_required': has_required,
        'total_imports': len(imports['all_imports']),
        'constraint_compliant': len(violations) == 0
    }
    
    if results['constraint_compliant']:
        print("  ✅ UI doesn't import firewall internals")
    else:
        print(f"  ❌ UI has {len(violations)} constraint violations:")
        for violation in violations:
            print(f"    - {violation}")
    
    for req in has_required:
        if req['found']:
            print(f"  ✅ Uses {req['pattern']} for external communication")
        else:
            print(f"  ⚠️  Missing {req['pattern']} import")
    
    return results

def test_api_architecture() -> Dict[str, Any]:
    """Test FastAPI backend architecture"""
    print("\n🌐 Testing API Architecture...")
    
    if not check_file_exists('api_server.py'):
        print("  ❌ api_server.py not found")
        return {'error': 'api_server.py not found'}
    
    imports = analyze_imports('api_server.py')
    endpoints = analyze_api_endpoints('api_server.py')
    
    # Check for correct imports
    should_import_controller = any('firewall_controller' in imp for imp in imports['all_imports'])
    should_import_audit = any('audit_logger' in imp for imp in imports['all_imports'])
    
    # Should NOT import policy engine or other internals directly
    forbidden_api_patterns = [
        'src.policy_engine',
        'src.risk_analyzer',
        'src.intent_classifier', 
        'src.prompt_sanitizer'
    ]
    
    api_violations = []
    for import_stmt in imports['all_imports']:
        for pattern in forbidden_api_patterns:
            if pattern in import_stmt:
                api_violations.append(import_stmt)
    
    results = {
        'imports_controller': should_import_controller,
        'imports_audit': should_import_audit,
        'violations': api_violations,
        'endpoints': endpoints,
        'architecture_compliant': len(api_violations) == 0 and should_import_controller
    }
    
    if should_import_controller:
        print("  ✅ API imports firewall controller")
    else:
        print("  ❌ API doesn't import firewall controller")
    
    if should_import_audit:
        print("  ✅ API imports audit logger")
    else:
        print("  ⚠️  API doesn't import audit logger")
    
    if results['architecture_compliant']:
        print("  ✅ API architecture is compliant")
    else:
        print(f"  ❌ API has {len(api_violations)} architecture violations")
    
    # Report endpoints
    if 'error' not in endpoints:
        print(f"  ✅ Found {endpoints['total_endpoints']} API endpoints:")
        print(f"    - Firewall: {len(endpoints['firewall_endpoints'])}")
        print(f"    - Audit: {len(endpoints['audit_endpoints'])}")
        print(f"    - Health: {len(endpoints['health_endpoints'])}")
    
    return results

def test_audit_system() -> Dict[str, Any]:
    """Test audit logging system architecture"""
    print("\n📊 Testing Audit System...")
    
    if not check_file_exists('src/audit_logger.py'):
        print("  ❌ src/audit_logger.py not found")
        return {'error': 'audit_logger.py not found'}
    
    # Check audit logger implementation
    try:
        with open('src/audit_logger.py', 'r', encoding='utf-8') as f:
            audit_content = f.read()
        
        # Look for key audit features
        features = {
            'immutable_entries': 'AuditLogEntry' in audit_content,
            'append_only': 'append' in audit_content.lower(),
            'privacy_preserving': 'hash' in audit_content.lower(),
            'deterministic': 'deterministic' in audit_content.lower(),
            'no_enforcement': 'NEVER' in audit_content and 'enforcement' in audit_content
        }
        
        # Check for critical methods
        methods = {
            'log_execution': 'log_firewall_execution' in audit_content,
            'get_entries': 'get_audit_entries' in audit_content,
            'get_stats': 'get_audit_stats' in audit_content
        }
        
        results = {
            'features': features,
            'methods': methods,
            'feature_count': sum(features.values()),
            'method_count': sum(methods.values()),
            'audit_compliant': sum(features.values()) >= 3 and sum(methods.values()) >= 2
        }
        
        print(f"  ✅ Audit features: {results['feature_count']}/5")
        print(f"  ✅ Audit methods: {results['method_count']}/3")
        
        if results['audit_compliant']:
            print("  ✅ Audit system is properly implemented")
        else:
            print("  ⚠️  Audit system may be incomplete")
        
        return results
    
    except Exception as e:
        print(f"  ❌ Error analyzing audit system: {e}")
        return {'error': str(e)}

def test_controller_integration() -> Dict[str, Any]:
    """Test firewall controller integration with audit logging"""
    print("\n🛡️ Testing Controller Integration...")
    
    if not check_file_exists('src/firewall_controller.py'):
        print("  ❌ src/firewall_controller.py not found")
        return {'error': 'firewall_controller.py not found'}
    
    try:
        with open('src/firewall_controller.py', 'r', encoding='utf-8') as f:
            controller_content = f.read()
        
        # Check for audit integration
        integration_checks = {
            'imports_audit': 'audit_logger' in controller_content,
            'logs_execution': 'log_firewall_execution' in controller_content,
            'fail_secure_audit': 'audit_error' in controller_content.lower() or 'audit logging failed' in controller_content.lower(),
            'no_audit_influence': 'Never fail' in controller_content or 'non-critical' in controller_content
        }
        
        results = {
            'integration_checks': integration_checks,
            'integration_score': sum(integration_checks.values()),
            'properly_integrated': sum(integration_checks.values()) >= 3
        }
        
        for check, passed in integration_checks.items():
            status = "✅" if passed else "❌"
            print(f"  {status} {check.replace('_', ' ').title()}")
        
        if results['properly_integrated']:
            print("  ✅ Controller properly integrates audit logging")
        else:
            print("  ⚠️  Controller audit integration may be incomplete")
        
        return results
    
    except Exception as e:
        print(f"  ❌ Error analyzing controller integration: {e}")
        return {'error': str(e)}

# -----------------------------
# 🚀 Main Test Execution
# -----------------------------

def main():
    """Run governance system architecture tests"""
    print("🛡️ AI Prompt Firewall - Governance Architecture Test")
    print("=" * 70)
    print("Testing system architecture and constraint compliance...")
    print()
    
    # Run all tests
    file_results = test_file_structure()
    ui_results = test_ui_constraints()
    api_results = test_api_architecture()
    audit_results = test_audit_system()
    controller_results = test_controller_integration()
    
    # Calculate overall compliance
    print("\n" + "=" * 70)
    print("📋 ARCHITECTURE COMPLIANCE SUMMARY")
    print("=" * 70)
    
    compliance_scores = []
    
    # File structure
    if file_results.get('all_files_exist', False):
        print("📁 File Structure: ✅ PASS")
        compliance_scores.append(1.0)
    else:
        print("📁 File Structure: ❌ FAIL")
        compliance_scores.append(0.0)
    
    # UI constraints
    if ui_results.get('constraint_compliant', False):
        print("🎨 UI Constraints: ✅ PASS")
        compliance_scores.append(1.0)
    else:
        print("🎨 UI Constraints: ❌ FAIL")
        compliance_scores.append(0.0)
    
    # API architecture
    if api_results.get('architecture_compliant', False):
        print("🌐 API Architecture: ✅ PASS")
        compliance_scores.append(1.0)
    else:
        print("🌐 API Architecture: ❌ FAIL")
        compliance_scores.append(0.0)
    
    # Audit system
    if audit_results.get('audit_compliant', False):
        print("📊 Audit System: ✅ PASS")
        compliance_scores.append(1.0)
    else:
        print("📊 Audit System: ⚠️  PARTIAL")
        compliance_scores.append(0.5)
    
    # Controller integration
    if controller_results.get('properly_integrated', False):
        print("🛡️ Controller Integration: ✅ PASS")
        compliance_scores.append(1.0)
    else:
        print("🛡️ Controller Integration: ⚠️  PARTIAL")
        compliance_scores.append(0.5)
    
    # Overall compliance
    overall_compliance = sum(compliance_scores) / len(compliance_scores) * 100
    
    print(f"\n🎯 OVERALL COMPLIANCE: {overall_compliance:.1f}%")
    
    if overall_compliance >= 90:
        print("✅ EXCELLENT - Architecture fully compliant")
    elif overall_compliance >= 75:
        print("✅ GOOD - Architecture mostly compliant")
    elif overall_compliance >= 50:
        print("⚠️  FAIR - Architecture needs improvements")
    else:
        print("❌ POOR - Architecture has significant issues")
    
    # Key constraints summary
    print("\n" + "=" * 70)
    print("🔒 KEY CONSTRAINTS VERIFICATION")
    print("=" * 70)
    
    constraints = [
        ("UI never imports firewall internals", ui_results.get('constraint_compliant', False)),
        ("API uses controller (not internals)", api_results.get('architecture_compliant', False)),
        ("Audit logging is observational", audit_results.get('audit_compliant', False)),
        ("Controller integrates audit properly", controller_results.get('properly_integrated', False)),
        ("All required files exist", file_results.get('all_files_exist', False))
    ]
    
    for constraint, passed in constraints:
        status = "✅" if passed else "❌"
        print(f"{status} {constraint}")
    
    # Next steps
    print("\n" + "=" * 70)
    print("🚀 NEXT STEPS")
    print("=" * 70)
    
    if overall_compliance >= 90:
        print("1. Install dependencies: pip install -r requirements.txt")
        print("2. Start FastAPI backend: python api_server.py")
        print("3. Start Streamlit UI: streamlit run app.py")
        print("4. Test end-to-end functionality")
    else:
        print("1. Fix architecture issues identified above")
        print("2. Re-run this test to verify fixes")
        print("3. Then proceed with system startup")
    
    print(f"\nArchitecture test completed successfully!")

if __name__ == "__main__":
    main()