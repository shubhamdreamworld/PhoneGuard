package com.biofield.securitymanager.data.repo

import com.biofield.securitymanager.data.db.FindingDao
import com.biofield.securitymanager.data.db.ScanRunDao
import com.biofield.securitymanager.data.db.ScanRunEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class FindingsRepository @Inject constructor(
    private val findingDao: FindingDao,
    private val scanRunDao: ScanRunDao,
    private val mapper: FindingMapper,
) {
    fun observeCurrent(): Flow<List<Finding>> = findingDao.observeCurrent().map { l -> l.map(mapper::toFinding) }
    fun observeCurrentForApp(pkg: String): Flow<List<Finding>> = findingDao.observeCurrentForApp(pkg).map { l -> l.map(mapper::toFinding) }
    fun observe(id: Long): Flow<Finding?> = findingDao.observe(id).map { it?.let(mapper::toFinding) }
    fun observeLatestRun(): Flow<ScanRunEntity?> = scanRunDao.observeLatestCompleted()
    fun observeRuns(): Flow<List<ScanRunEntity>> = scanRunDao.observeAll()
    suspend fun findingsForRun(runId: Long): List<Finding> = findingDao.forRun(runId).map(mapper::toFinding)
}
