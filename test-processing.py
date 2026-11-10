"""Тестовый скрипт для проверки препроцессинга"""
from preproc.pipeline import K8sMasker
from preproc.pipeline import K8sDatasetPreprocessor
from preproc.filter import is_noise
from json_loader import load_logs_from_file


def test_preprocessing():
    """Тестирует препроцессинг на примерах логов"""
    
    # Создаем препроцессор
    preprocessor = K8sDatasetPreprocessor(max_tokens=256)
    
    # Тестовые логи (сырые)
    filepath = "logs.json"
    raw_logs = load_logs_from_file(filepath)
    # raw_logs = [
    #     # 1. OOM ошибка с timestamp и IP
    #     "2024-01-15T14:30:45Z Pod nginx-7d4f9b8c-x9z2y killed due to OOM at 10.0.0.1",
        
    #     # 2. CrashLoopBackOff
    #     "Back-off restarting failed container api-server-5f8b9c7d4a-m2n3p",
        
    #     # 3. ImagePullBackOff
    #     "Failed to pull image nginx:latest: repository does not exist",
        
    #     # 4. Network error
    #     "Connection to 192.168.1.100:8080 timed out after 30000ms",
        
    #     # 5. Healthcheck (должен быть отфильтрован как шум)
    #     "GET /healthz 200 OK",
        
    #     # 6. Debug log (должен быть отфильтрован)
    #     "level=debug msg=processing request id=12345",
    
        
    #     # 7. Stack trace (Java exception)
    #     """java.lang.NullPointerException: Cannot invoke method on null object
    # at com.example.Service.process(Service.java:42)
    # at com.example.Controller.handle(Controller.java:15)
    # at sun.reflect.NativeMethodAccessorImpl.invoke(NativeMethodAccessorImpl.java:62)
    # at org.apache.catalina.core.ApplicationFilterChain.doFilter(ApplicationFilterChain.java:166)
    # at org.springframework.web.filter.OncePerRequestFilter.doFilter(OncePerRequestFilter.java:101)
    # at org.apache.catalina.core.ApplicationFilterChain.doFilter(ApplicationFilterChain.java:166)
    # at org.springframework.security.web.FilterChainProxy.doFilter(FilterChainProxy.java:327)
    # at org.apache.catalina.core.ApplicationFilterChain.doFilter(ApplicationFilterChain.java:166)
    # at org.springframework.web.servlet.DispatcherServlet.doDispatch(DispatcherServlet.java:991)
    # at org.apache.catalina.core.ApplicationFilterChain.doFilter(ApplicationFilterChain.java:166)""",
        
    #     # 8. Config error
    #     "Error: configmap my-config not found in namespace default",
        
    #     # 9. UUID в логе
    #     "Request failed with trace-id 550e8400-e29b-41d4-a716-446655440000",
        
    #     # 10. Normal log (должен пройти как NORMAL)
    #     "Application started successfully on port 8080"
    # ]
    
    print("=" * 80)
    print("ТЕСТИРОВАНИЕ ПРЕПРОЦЕССИНГА KUBERNETES ЛОГОВ")
    print("=" * 80)
    print()
    
    # Обрабатываем каждый лог отдельно
    for i, raw_log in enumerate(raw_logs, 1):
        print(f"--- Лог #{i} ---")
        print(f"СЫРОЙ: {raw_log[:150]}{'...' if len(raw_log) > 150 else ''}")
        
        # Проверяем на шум
        
        if is_noise(raw_log):
            print("СТАТУС: ❌ ШУМ (отфильтрован)")
        else:
            # Обрабатываем
            clean_log = preprocessor.process_log(raw_log)
            print(f"ЧИСТЫЙ: {clean_log[:150]}{'...' if len(clean_log) > 150 else ''}")
            print("СТАТУС: ✅ Обработан")
        
        # print()
    
    # Тестируем batch обработку
    print("=" * 80)
    print("BATCH ОБРАБОТКА")
    print("=" * 80)
    print()
    
    clean_logs = preprocessor.process_batch(raw_logs)
    
    print(f"Всего логов: {len(raw_logs)}")
    print(f"После фильтрации: {len(clean_logs)}")
    print(f"Отфильтровано: {len(raw_logs) - len(clean_logs)}")
    print()
    
    # print("Результаты batch обработки:")
    # for i, log in enumerate(clean_logs, 1):
    #     # print(f"{i}. {log[:100]}{'...' if len(log) > 100 else ''}")


if __name__ == "__main__":
    test_preprocessing()