function loadDashboardCharts(includeTopIps = false) {
    fetch('/api/stats_data')
        .then(response => response.json())
        .then(data => {
            
            // Shared styling for Dark Theme
            Chart.defaults.color = '#9ca3af';
            Chart.defaults.font.family = 'Inter';

            // Category Pie Chart
            const catCtx = document.getElementById('categoryChart');
            if(catCtx) {
                new Chart(catCtx, {
                    type: 'pie',
                    data: {
                        labels: Object.keys(data.categories),
                        datasets: [{
                            data: Object.values(data.categories),
                            backgroundColor: [
                                '#ef4444', '#f59e0b', '#3b82f6', '#10b981', '#8b5cf6'
                            ],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        plugins: {
                            title: { display: true, text: 'Attack Categories', color: '#f3f4f6' }
                        }
                    }
                });
            }

            // Timeline Line Chart
            const timeCtx = document.getElementById('timelineChart');
            if(timeCtx) {
                new Chart(timeCtx, {
                    type: 'line',
                    data: {
                        labels: Object.keys(data.timeline),
                        datasets: [{
                            label: 'Alerts per Hour',
                            data: Object.values(data.timeline),
                            borderColor: '#3b82f6',
                            backgroundColor: 'rgba(59, 130, 246, 0.2)',
                            fill: true,
                            tension: 0.4
                        }]
                    },
                    options: {
                        responsive: true,
                        plugins: {
                            title: { display: true, text: 'Attack Timeline', color: '#f3f4f6' }
                        },
                        scales: {
                            y: { beginAtZero: true, grid: { color: '#374151' } },
                            x: { grid: { display: false } }
                        }
                    }
                });
            }
            
            // Top IPs Bar Chart
            if(includeTopIps) {
                const ipCtx = document.getElementById('topIpChart');
                if(ipCtx) {
                    new Chart(ipCtx, {
                        type: 'bar',
                        data: {
                            labels: Object.keys(data.top_ips),
                            datasets: [{
                                label: 'Attack Count',
                                data: Object.values(data.top_ips),
                                backgroundColor: '#ef4444'
                            }]
                        },
                        options: {
                            responsive: true,
                            plugins: {
                                title: { display: true, text: 'Top Attacking IPs', color: '#f3f4f6' }
                            },
                            scales: {
                                y: { beginAtZero: true, grid: { color: '#374151' } },
                                x: { grid: { display: false } }
                            }
                        }
                    });
                }
            }
        });
}
