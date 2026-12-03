package com.service;

import javax.sql.DataSource;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.stereotype.Component;
import org.springframework.jdbc.core.JdbcTemplate;

/** Persists creation-time configuration and task failure evidence. */
@Component("taskEvidenceSchema")
public class TaskEvidenceSchema implements InitializingBean {
    private final DataSource source;
    public TaskEvidenceSchema(DataSource source) { this.source = source; }
    public void afterPropertiesSet() throws Exception {
        ensureColumn("catalog_connected", "TINYINT NULL");
        ensureColumn("failure_message", "VARCHAR(1000) NULL");
    }
    private void ensureColumn(String column, String definition) throws Exception {
        try (var connection = source.getConnection();
             var columns = connection.getMetaData().getColumns(connection.getCatalog(), null, "eval_task", column)) {
            if (columns.next()) return;
        }
        try {
            new JdbcTemplate(source).execute("ALTER TABLE eval_task ADD COLUMN " + column + " " + definition);
        } catch (org.springframework.dao.DataAccessException exception) {
            try (var connection = source.getConnection();
                 var columns = connection.getMetaData().getColumns(connection.getCatalog(), null, "eval_task", column)) {
                if (!columns.next()) throw exception;
            }
        }
    }
}
