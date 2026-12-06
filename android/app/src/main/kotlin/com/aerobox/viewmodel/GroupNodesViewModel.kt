package com.aerobox.viewmodel

import android.app.Application
import com.aerobox.data.model.Subscription
import com.aerobox.data.repository.SubscriptionRepository

class GroupNodesViewModel(
    application: Application,
    private val repository: SubscriptionRepository
) : OperationViewModel(application) {
    fun observeSubscription(id: Long) = repository.observeSubscriptionById(id)
    fun observeNodes(id: Long) = repository.observeNodesInGroup(id)
    fun renameLocalGroup(group: Subscription, name: String) = runOperation { repository.renameLocalGroup(group, name) }
    fun deleteGroup(group: Subscription) = runOperation { repository.deleteSubscription(group) }
    fun deleteNode(id: Long) = runOperation { repository.deleteNodes(listOf(id)) }
}
